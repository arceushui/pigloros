//! The Commit's call over a real Reserved pass and its candidate.

use pos_core::community_lifecycle::{
    CommunityArtifactKindV1, CommunityArtifactOperationV1, CommunityArtifactPurposeV1,
    CommunityClockBoundV1, CommunityClockLatchV1, CommunityCurrentViewInputV1,
    CommunityCurrentViewV1, CommunityDecisionRowV1, CommunityDependencyBundleV1,
    CommunityGraphRootV1, CommunityHostProgressV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationReferenceV1, CommunityMemberProgressV1, CommunityMemberSlotsV1,
    CommunityPassKeyV1, CommunityRecordKindsV1, CommunitySharedCountsV1, CommunityTrustViewRowV1,
};
use pos_core::{AuthorityTrustRootSealV1, Hash};
use zeroize::Zeroizing;

use super::super::candidate::tests::{finishing, omissions_at, output, supplied, HOST_TICK, ITEMS};
use super::super::candidate::CommunityFinishMemberSuppliedV1;
use super::super::tests::member_digests;
use super::{CommunityFinishCandidateV1, CommunityFinishCommitSuppliedV1, CommunityFinishCommitV1};
use crate::community::extractor::CommunityArtifactBatchV1;
use crate::community::pass_commit::build_commit_records;
use crate::community::pass_publish::tests::{publication, OPERATION};
use crate::community::pass_transaction::minted_state_ref;
use crate::community::protection::{
    CommunityArtifactProtectorV1, CommunityProtectedRecordV1, CommunityProtectionCohortV1,
    CommunityRecordEvidenceV1,
};
use crate::community::{
    CommunityCommitAuthorityV1, CommunityCommitMetadataV1, CommunityPassRunFactsV1,
    CommunityPassWorkerOutputV1, CommunityQuarantineContextV1, MemoryCommunityDomainV1,
};
use crate::community_initialization_fixture::{hash, target, Fallible, HORIZON};

type TestResult = Fallible<()>;

const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();

fn row(byte: u8) -> CommunityDecisionRowV1 {
    CommunityDecisionRowV1 {
        decision_digest: hash(byte),
        request_digest: hash(byte + 1),
        leaf_grant_id: hash(byte + 2),
        authority_timeline: target(),
        head_seq: u64::from(byte),
        revocation_epoch: 1,
        policy_revision: hash(byte + 3),
    }
}

pub(in crate::community) fn authority(metadata: bool) -> CommunityCommitAuthorityV1 {
    CommunityCommitAuthorityV1 {
        execute_rows: vec![row(40)],
        source_rows: vec![row(10)],
        metadata: metadata.then(|| CommunityCommitMetadataV1 {
            row: row(30),
            expires_at_micros: 300,
        }),
        recipient_identity_digest: hash(74),
        clock_bound: CommunityClockBoundV1 {
            reservation_id: 1,
            reservation_sample_micros: 100,
            decision_bound_micros: 200,
        },
    }
}

fn run_facts() -> CommunityPassRunFactsV1 {
    CommunityPassRunFactsV1 {
        timeline: target(),
        reservation_operation_id: OPERATION,
        generation: [2; 16],
        selected_head: hash(1),
        quote: Zeroizing::new(b"quote".to_vec()),
        scope_binding: Zeroizing::new(b"scope".to_vec()),
        provenance: Zeroizing::new(b"provenance".to_vec()),
        members: Vec::new(),
    }
}

pub(in crate::community) fn view_of(
    domain: &MemoryCommunityDomainV1,
) -> Fallible<CommunityCurrentViewV1> {
    let selected = domain.agreed_view(target()).copied().ok_or("a view")?;
    Ok(CommunityCurrentViewV1::new(CommunityCurrentViewInputV1 {
        store_incarnation: domain.store_incarnation(),
        timeline: target(),
        generation: domain.pass_read(target())?.generation,
        inventory_generation: domain.inventory_generation,
        frontier: selected.frontier,
        selected_head: Some(selected.head_ref),
        scope_rows: Vec::new(),
        authority_rows: Vec::new(),
        trust_rows: vec![CommunityTrustViewRowV1 {
            scope: "pigloros.trust".to_owned(),
            plugin_id: "pigloros.plugin".to_owned(),
            policy_digest: hash(0x21),
            policy_floor: 0,
            release_floor: 0,
            highest_trusted_utc_second: 0,
            active_manifest_digest: hash(0x22),
            active_release_digest: hash(0x23),
        }],
        key_rows: Vec::new(),
        clock_latch: CommunityClockLatchV1 {
            overrun_count: 0,
            latched: false,
        },
    })?)
}

/// A protector over `kinds` for `purpose`, which also needs the proof kind.
fn protector_for(
    pass_key: CommunityPassKeyV1,
    purpose: CommunityArtifactPurposeV1,
    kinds: &[CommunityArtifactKindV1],
) -> Fallible<CommunityArtifactProtectorV1> {
    let allowed = kinds.iter().fold(
        CommunityRecordKindsV1::empty().with(CommunityArtifactKindV1::ClassificationProof),
        |set, kind| set.with(*kind),
    );
    Ok(CommunityArtifactProtectorV1::provision(
        &SEAL,
        CommunityProtectionCohortV1 {
            parent_operation: CommunityArtifactOperationV1::Pass(pass_key),
            timeline: target(),
            generation: pass_key.generation(),
            purpose,
            scope_set_digest: hash(40),
            scope_cover_digest: hash(41),
            evidence_not_after_micros: HORIZON,
            allowed_record_kinds: allowed,
            member_slots: CommunityMemberSlotsV1::empty(),
            authority_request_digest: hash(42),
        },
    )?)
}

/// Whether the registered record of `magic` is replay evidence.
fn is_replay_evidence(magic: [u8; 4]) -> bool {
    [*b"CIV1", *b"CRR1"].contains(&magic)
}

type Protectors = (CommunityArtifactProtectorV1, CommunityArtifactProtectorV1);

/// The state protector and the replay evidence protector over `named`.
fn protectors_for(
    pass_key: CommunityPassKeyV1,
    named: &[([u8; 4], CommunityArtifactKindV1)],
) -> Fallible<Protectors> {
    let kinds_of = |replay: bool| -> Vec<CommunityArtifactKindV1> {
        named
            .iter()
            .filter(|(magic, _)| is_replay_evidence(*magic) == replay)
            .map(|(_, kind)| *kind)
            .collect()
    };
    Ok((
        protector_for(
            pass_key,
            CommunityArtifactPurposeV1::ExecutionState,
            &kinds_of(false),
        )?,
        protector_for(
            pass_key,
            CommunityArtifactPurposeV1::ReplayEvidence,
            &kinds_of(true),
        )?,
    ))
}

/// The record of `kind` and `magic` under the protector its purpose needs.
fn protect_one(
    (state, replay): &mut Protectors,
    (magic, kind): ([u8; 4], CommunityArtifactKindV1),
    at: u8,
) -> Result<CommunityProtectedRecordV1, Error> {
    let protector = if is_replay_evidence(magic) {
        replay
    } else {
        state
    };
    protector.protect(
        kind,
        &[at],
        CommunityRecordEvidenceV1 {
            owner_binding_digest: hash(43),
            host_provenance_digest: hash(44),
            children: &[],
        },
    )
}

fn protected(
    pass_key: CommunityPassKeyV1,
    named: &[([u8; 4], CommunityArtifactKindV1)],
) -> Fallible<Vec<CommunityProtectedRecordV1>> {
    let mut set = protectors_for(pass_key, named)?;
    Ok(named
        .iter()
        .zip(0_u8..)
        .map(|(entry, at)| protect_one(&mut set, *entry, at))
        .collect::<Result<Vec<_>, Error>>()?)
}

fn pass_key_of(domain: &MemoryCommunityDomainV1) -> Fallible<CommunityPassKeyV1> {
    Ok(domain
        .pass_record(target(), OPERATION)
        .ok_or("a record")?
        .reserved
        .reservation
        .pass_key)
}

/// The magic and kind of each candidate record and of the recording.
fn named_of(
    domain: &MemoryCommunityDomainV1,
    finish: &CommunityFinishCandidateV1<'_>,
) -> Fallible<Vec<([u8; 4], CommunityArtifactKindV1)>> {
    let recording = finish.recording(domain)?;
    Ok(finish
        .candidate()
        .records()
        .chain([&recording])
        .map(|record| (record.magic(), record.kind()))
        .collect())
}

/// A batch of one protected record per entry of `named`.
fn batch_over(
    domain: &MemoryCommunityDomainV1,
    named: &[([u8; 4], CommunityArtifactKindV1)],
    graph_root: Option<Hash>,
) -> Fallible<CommunityArtifactBatchV1> {
    let pass_key = pass_key_of(domain)?;
    Ok(CommunityArtifactBatchV1::assembled_for_test(
        (target(), pass_key.generation()),
        protected(pass_key, named)?,
        graph_root,
        Vec::new(),
    ))
}

/// One protected record per candidate record and one for the recording, of
/// the kinds the candidate gives them. The replay evidence has its own
/// protector.
pub(in crate::community) fn batch_of(
    domain: &MemoryCommunityDomainV1,
    finish: &CommunityFinishCandidateV1<'_>,
) -> Fallible<CommunityArtifactBatchV1> {
    let root = CommunityGraphRootV1::from_canonical_cbor(finish.candidate().graph_root())?.digest();
    batch_over(domain, &named_of(domain, finish)?, Some(root))
}

/// The state revision the first roster member's CMS1 names.
fn first_digest(
    domain: &MemoryCommunityDomainV1,
    finish: &CommunityFinishCandidateV1<'_>,
) -> Fallible<Hash> {
    let first = member_digests(domain)?[0];
    Ok(finish
        .candidate()
        .member_progress()
        .filter_map(|(_, bytes)| CommunityMemberProgressV1::from_canonical_cbor(bytes).ok())
        .map(|progress| *progress.as_input())
        .find(|progress| progress.member_binding_digest == first)
        .ok_or("a progress")?
        .state_revision_digest)
}

/// The first roster member's CSR1 among the candidate's records.
fn first_revision(
    domain: &MemoryCommunityDomainV1,
    finish: &CommunityFinishCandidateV1<'_>,
) -> Fallible<usize> {
    let digest = first_digest(domain, finish)?;
    finish
        .candidate()
        .records()
        .position(|record| record.magic() == *b"CSR1" && record.logical_digest() == digest)
        .ok_or_else(|| "a revision".into())
}

fn assert_minted(
    head_ref: CommunityMaterializationReferenceV1,
    record: &CommunityProtectedRecordV1,
) {
    let fields = record.registration().fields();
    assert_eq!(head_ref.owner_reference, fields.owner_reference);
    assert_eq!(head_ref.artifact_class, fields.artifact_class);
    assert_eq!(head_ref.object_address, record.object_address());
    assert_eq!(head_ref.artifact_digest, fields.artifact_digest);
    assert_eq!(
        head_ref.registration_address,
        record.registration().address()
    );
    assert_ne!(head_ref.attestation_address, Hash::zero());
}

/// What the host holds besides the finish: the batch, the Run's facts and
/// the view.
struct Prepared {
    batch: CommunityArtifactBatchV1,
    run: CommunityPassRunFactsV1,
    view: CommunityCurrentViewV1,
}

fn prepared(
    domain: &MemoryCommunityDomainV1,
    finish: &CommunityFinishCandidateV1<'_>,
) -> Fallible<Prepared> {
    Ok(Prepared {
        batch: batch_of(domain, finish)?,
        run: run_facts(),
        view: view_of(domain)?,
    })
}

fn assemble_over<'a>(
    domain: &MemoryCommunityDomainV1,
    finish: &'a CommunityFinishCandidateV1<'a>,
    (host, context, metadata): (&'a Prepared, CommunityQuarantineContextV1<'a>, bool),
) -> Result<CommunityFinishCommitV1<'a>, Error> {
    domain.assemble_commit(
        &SEAL,
        finish,
        (
            &host.batch,
            CommunityFinishCommitSuppliedV1 {
                context,
                run: &host.run,
                view: &host.view,
                copies: &[],
                authority: authority(metadata),
                closure: vec![hash(0x91)],
                observation: None,
                scope_rows: vec![(hash(0x92), Vec::new())],
                writer_time_micros: 150,
            },
        ),
    )
}

/// The member outputs of a pass that validated two annotations each, so the
/// retained one leaves an omission.
fn annotating_outputs() -> [CommunityPassWorkerOutputV1; 2] {
    [0, 1].map(|at| CommunityPassWorkerOutputV1 {
        validated_annotation_count: 2,
        ..output(at)
    })
}

fn annotate<'a>(
    members: &mut [CommunityFinishMemberSuppliedV1<'a>],
    outputs: &'a [CommunityPassWorkerOutputV1; 2],
) {
    for member in members {
        member.omissions = omissions_at(member.roster_index);
        member.annotations = &ITEMS[member.roster_index];
        member.output = &outputs[member.roster_index];
    }
}

/// Assemble the Commit's call over the finish and run `check` over it.
fn committing(
    annotated: bool,
    check: impl FnOnce(
        &MemoryCommunityDomainV1,
        (&CommunityFinishCandidateV1<'_>, &CommunityArtifactBatchV1),
        &CommunityFinishCommitV1<'_>,
    ) -> TestResult,
) -> TestResult {
    finishing(|case, parts, steps| {
        let mut members = parts.members(steps);
        let outputs = annotating_outputs();
        if annotated {
            annotate(&mut members, &outputs);
        }
        let context = publication(&case.profile, &case.policy).context;
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let host = prepared(domain, &finish)?;
        let commit = assemble_over(domain, &finish, (&host, context, true))?;
        check(domain, (&finish, &host.batch), &commit)
    })
}

#[test]
fn the_effects_are_read_off_the_candidate_and_the_head_ref_off_the_records() -> TestResult {
    committing(false, |domain, (finish, batch), commit| {
        let effects = commit.effects();
        let sealed = finish.seal_input().candidate;
        assert_eq!(effects.graph, finish.candidate().graph_counts());
        let counts = |shared: CommunitySharedCountsV1| {
            (
                shared.nodes,
                shared.edges,
                shared.declared_inputs,
                shared.encoded_record_bytes,
            )
        };
        assert_eq!(counts(effects.additions), counts(sealed.additions));
        assert_eq!(effects.annotations, 0);
        assert_eq!(effects.host_tick, HOST_TICK);
        assert_eq!(effects.closure, vec![hash(0x91)]);
        assert!(effects.observation.is_none());
        let rows: Vec<(Hash, usize)> = effects
            .scope_rows
            .iter()
            .map(|(digest, members)| (*digest, members.len()))
            .collect();
        assert_eq!(rows, vec![(hash(0x92), 0)]);
        let at = first_revision(domain, finish)?;
        assert_minted(effects.head_ref, &batch.records()[at]);
        Ok(())
    })
}

#[test]
fn the_retained_annotation_is_charged_to_the_additions() -> TestResult {
    committing(true, |domain, (finish, _), commit| {
        let input = finish.seal_input();
        let charge = domain
            .plan_annotations(&input)?
            .records
            .ok_or("annotation records")?
            .charge();
        let (effects, base) = (commit.effects(), input.candidate.additions);
        assert_eq!(effects.annotations, 1);
        assert_eq!(effects.additions.nodes, base.nodes + 1);
        assert_eq!(effects.additions.edges, base.edges + charge.edges);
        assert_eq!(
            effects.additions.encoded_record_bytes,
            base.encoded_record_bytes + charge.bytes
        );
        assert!(charge.bytes > 0);
        assert_eq!(effects.additions.declared_inputs, base.declared_inputs);
        Ok(())
    })
}

#[test]
fn the_call_carries_the_records_the_candidate_and_the_host_fixed() -> TestResult {
    committing(false, |_, (finish, batch), commit| {
        let call = commit.finish();
        let candidate = finish.candidate();
        let plaintexts = call.plaintexts;
        assert_eq!(plaintexts.quote, b"quote");
        assert_eq!(plaintexts.scope_binding, b"scope");
        assert_eq!(plaintexts.provenance, b"provenance");
        assert_eq!(plaintexts.graph_root, candidate.graph_root());
        assert_eq!(plaintexts.host_progress, candidate.host_progress());
        assert_eq!(plaintexts.selected_head, candidate.selected_head());
        let progress: Vec<&[u8]> = candidate
            .member_progress()
            .map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(plaintexts.member_progress, progress.as_slice());
        assert_eq!(call.batch.records().len(), batch.records().len());
        assert_eq!(call.names.len(), batch.records().len());
        assert_eq!(call.writer_time_micros, 150);
        assert!(call.copies.is_empty());
        assert_eq!(call.authority.recipient_identity_digest, hash(74));
        assert_eq!(
            call.seal.candidate.graph_counts,
            finish.candidate().graph_counts()
        );
        Ok(())
    })
}

#[test]
fn a_refused_metadata_decision_is_unavailable() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let context = publication(&case.profile, &case.policy).context;
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let host = prepared(domain, &finish)?;
        let refused = assemble_over(domain, &finish, (&host, context, false));
        assert_eq!(refused.err(), Some(Error::EvidenceUnavailable));
        Ok(())
    })
}

/// The Seal staged over the candidate, as the Commit's records read it.
fn staged_over(
    domain: &MemoryCommunityDomainV1,
    finish: &CommunityFinishCandidateV1<'_>,
) -> Fallible<crate::community::CommunityStagedSealV1> {
    let input = finish.seal_input();
    let plan = domain.plan_annotations(&input)?;
    let recording = finish.candidate().replay_recording(&plan)?;
    Ok(domain.stage_seal(&input, recording.logical_digest(), &plan)?)
}

#[test]
fn the_graph_tick_and_head_ref_are_what_the_commit_re_derives() -> TestResult {
    committing(false, |domain, (finish, batch), commit| {
        let staged = staged_over(domain, finish)?;
        let sealed = staged.sealed();
        let bundle = CommunityDependencyBundleV1::from_canonical_cbor(&sealed.dependency_bundle)?;
        let effects = commit.effects();
        assert_eq!(effects.graph, bundle.as_input().graph_counts);
        let host =
            CommunityHostProgressV1::from_canonical_cbor(finish.candidate().host_progress())?;
        assert_eq!(host.host_tick(), Some(effects.host_tick));
        let record = domain.pass_record(target(), OPERATION).ok_or("a record")?;
        let facts = domain.commit_facts(
            &record.reserved,
            (
                sealed.result_digest,
                finish.seal_input().candidate.candidate_head_digest,
                sealed.dependency_bundle_digest,
            ),
            (&commit.supplied.authority, commit.supplied.view, row(30)),
        );
        let records = build_commit_records(&SEAL, &facts, batch.records(), &commit.names)?;
        let minted = minted_state_ref(&records, first_digest(domain, finish)?);
        assert!(minted.ok_or("a minted ref")? == effects.head_ref);
        Ok(())
    })
}

#[test]
fn a_head_ref_the_records_do_not_mint_is_refused() -> TestResult {
    committing(false, |domain, (finish, batch), commit| {
        let staged = staged_over(domain, finish)?;
        let refused = domain.head_ref_of(
            &SEAL,
            (finish, staged.sealed()),
            (batch, &commit.names, &[]),
            &commit.supplied,
        );
        assert_eq!(refused.err(), Some(Error::InvalidBinding));
        Ok(())
    })
}

#[test]
fn a_pass_that_is_gone_has_no_head_ref() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let context = publication(&case.profile, &case.policy).context;
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let host = prepared(domain, &finish)?;
        let commit = assemble_over(domain, &finish, (&host, context, true))?;
        let staged = staged_over(domain, &finish)?;
        let domain = &mut case.domain.world.domain;
        let head_ref = |domain: &MemoryCommunityDomainV1| {
            domain.head_ref_of(
                &SEAL,
                (&finish, staged.sealed()),
                (&host.batch, &commit.names, &commit.progress),
                &commit.supplied,
            )
        };
        assert!(head_ref(domain)? == commit.effects().head_ref);
        domain.pass_records.remove(&(target(), OPERATION));
        assert_eq!(head_ref(domain).err(), Some(Error::InvalidBinding));
        Ok(())
    })
}

#[test]
fn a_pass_that_is_gone_is_unavailable_to_the_commit() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let context = publication(&case.profile, &case.policy).context;
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let host = prepared(domain, &finish)?;
        let domain = &mut case.domain.world.domain;
        domain.pass_records.remove(&(target(), OPERATION));
        let refused = assemble_over(domain, &finish, (&host, context, true));
        assert_eq!(refused.err(), Some(Error::EvidenceUnavailable));
        Ok(())
    })
}

#[test]
fn annotations_beyond_what_the_member_validated_are_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let mut members = parts.members(steps);
        for member in &mut members {
            member.omissions = omissions_at(member.roster_index);
            member.annotations = &ITEMS[member.roster_index];
        }
        let context = publication(&case.profile, &case.policy).context;
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let host = Prepared {
            batch: batch_over(domain, &[], None)?,
            run: run_facts(),
            view: view_of(domain)?,
        };
        let refused = assemble_over(domain, &finish, (&host, context, true));
        assert_eq!(refused.err(), Some(Error::InvalidBinding));
        Ok(())
    })
}

#[test]
fn a_batch_that_does_not_match_the_names_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let context = publication(&case.profile, &case.policy).context;
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let mut named = named_of(domain, &finish)?;
        named.pop();
        let host = Prepared {
            batch: batch_over(domain, &named, None)?,
            run: run_facts(),
            view: view_of(domain)?,
        };
        let refused = assemble_over(domain, &finish, (&host, context, true));
        assert_eq!(refused.err(), Some(Error::InvalidBinding));
        Ok(())
    })
}

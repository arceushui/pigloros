//! The Finish driver over a real driven pass: the Seal and the Commit end to
//! end.

use pos_core::community_lifecycle::{CommunityCurrentViewV1, CommunityLifecycleErrorV1 as Error};
use pos_core::AuthorityTrustRootSealV1;

use super::super::candidate::tests::{finishing, supplied, HOST_TICK};
use super::super::commit::tests::{authority, batch_of, view_of};

use super::CommunityFinishCommitSuppliedV1;
use crate::community::pass_publish::tests::{publication, OPERATION};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community::{CommunityPassRunFactsV1, CommunityQuarantineContextV1};
use crate::community_initialization_fixture::{hash, target, Fallible};

type TestResult = Fallible<()>;

const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();

fn host_values<'a>(
    context: CommunityQuarantineContextV1<'a>,
    (run, view): (&'a CommunityPassRunFactsV1, &'a CommunityCurrentViewV1),
    (metadata, writer_time_micros): (bool, u64),
) -> CommunityFinishCommitSuppliedV1<'a> {
    CommunityFinishCommitSuppliedV1 {
        context,
        run,
        view,
        copies: &[],
        authority: authority(metadata),
        closure: vec![hash(0x91)],
        observation: None,
        scope_rows: Vec::new(),
        writer_time_micros,
    }
}

#[test]
fn a_driven_pass_is_sealed_and_committed_with_the_derived_effects() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let context = publication(&case.profile, &case.policy).context;
        let view = view_of(&case.domain.world.domain)?;
        let mut derived = None;
        let domain = &mut case.domain.world.domain;
        let receipt =
            domain.drive_finish(&SEAL, &supplied(parts, &members, &[]), |domain, finish| {
                let batch = batch_of(domain, finish).map_err(|_| Error::InvalidBinding)?;
                let values = host_values(context, (&parts.run, &view), (true, 150));
                let commit = domain.assemble_commit(&SEAL, finish, (&batch, values))?;
                derived = Some((commit.effects().head_ref, commit.effects().graph));
                Ok((
                    batch,
                    host_values(context, (&parts.run, &view), (true, 150)),
                ))
            })?;
        let (head_ref, graph) = derived.ok_or("derived effects")?;
        assert_eq!(receipt.timeline(), target());
        assert_eq!(receipt.reservation_operation_id(), OPERATION);
        assert_eq!(
            domain.pass_status(target(), OPERATION),
            Some(CommunityPassStatusV1::Committed)
        );
        let state = domain.pass_states.get(&target()).ok_or("a state")?;
        assert_eq!(state.committed_tick, HOST_TICK);
        assert_eq!(state.graph, graph);
        assert!(state.closure.contains(&hash(0x91)));
        let selected = domain.agreed_view(target()).ok_or("an agreed head")?;
        assert!(selected.head_ref == head_ref);
        Ok(())
    })
}

#[test]
fn a_batch_the_host_cannot_build_leaves_the_pass_reserved() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let refused = domain.drive_finish(&SEAL, &supplied(parts, &members, &[]), |_, _| {
            Err(Error::EvidenceUnavailable)
        });
        assert_eq!(refused.err(), Some(Error::EvidenceUnavailable));
        assert_eq!(
            domain.pass_status(target(), OPERATION),
            Some(CommunityPassStatusV1::Reserved)
        );
        Ok(())
    })
}

#[test]
fn a_latched_or_busy_context_refuses_before_the_batch_is_asked_for() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let held = domain.enter_context()?;
        let busy = domain.drive_finish(&SEAL, &supplied(parts, &members, &[]), |_, _| {
            Err(Error::InvalidBinding)
        });
        assert_eq!(busy.err(), Some(Error::OperationActive));
        held.latch();
        drop(held);
        let closed = domain.drive_finish(&SEAL, &supplied(parts, &members, &[]), |_, _| {
            Err(Error::InvalidBinding)
        });
        assert_eq!(closed.err(), Some(Error::ContextClosed));
        Ok(())
    })
}

#[test]
fn a_pass_that_cannot_be_assembled_is_refused() -> TestResult {
    finishing(|case, parts, _| {
        let domain = &mut case.domain.world.domain;
        let refused = domain.drive_finish(&SEAL, &supplied(parts, &[], &[]), |_, _| {
            Err(Error::EvidenceUnavailable)
        });
        assert_eq!(refused.err(), Some(Error::InvalidBinding));
        Ok(())
    })
}

fn refused_with(
    metadata: bool,
    writer_time_micros: u64,
) -> Fallible<(Error, Option<CommunityPassStatusV1>, bool)> {
    let mut outcome = None;
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let context = publication(&case.profile, &case.policy).context;
        let view = view_of(&case.domain.world.domain)?;
        let domain = &mut case.domain.world.domain;
        let refused =
            domain.drive_finish(&SEAL, &supplied(parts, &members, &[]), |domain, finish| {
                let batch = batch_of(domain, finish).map_err(|_| Error::InvalidBinding)?;
                let values =
                    host_values(context, (&parts.run, &view), (metadata, writer_time_micros));
                Ok((batch, values))
            });
        outcome = Some((
            refused.err().ok_or("a refusal")?,
            domain.pass_status(target(), OPERATION),
            domain.pass_is_live(target(), OPERATION),
        ));
        Ok(())
    })?;
    outcome.ok_or_else(|| "an outcome".into())
}

#[test]
fn a_refused_metadata_decision_leaves_the_pass_reserved() -> TestResult {
    let (error, status, live) = refused_with(false, 150)?;
    assert_eq!(error, Error::EvidenceUnavailable);
    assert_eq!(status, Some(CommunityPassStatusV1::Reserved));
    assert!(live);
    Ok(())
}

#[test]
fn a_writer_time_past_the_bound_leaves_the_pass_sealed_and_live() -> TestResult {
    let (error, status, live) = refused_with(true, 250)?;
    assert_eq!(error, Error::ContextClosed);
    assert_eq!(status, Some(CommunityPassStatusV1::Sealed));
    assert!(live);
    Ok(())
}

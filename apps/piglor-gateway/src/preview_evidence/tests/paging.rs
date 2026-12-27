//! The pages of one read, and the cursors of a read that no longer holds.

use std::sync::atomic::Ordering;

use axum::{http::StatusCode, Router};
use pos_core::{
    counterfactual_store::test_fixtures::{
        draft, hash_field, id_field, invalidation_frame, invalidation_middle, uint,
    },
    CounterfactualInvalidationCommandV1, CounterfactualInvalidationInputV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1, ForkGenerationV1, Hash,
    PipelineDraftBatchV1, RecomputationFrontierBytesV1, SuffixInvalidationBytesV1,
};
use pos_runtime::CounterfactualHostPortsV1;
use serde_json::Value;

use super::{
    lab::{
        fork_timeline, knowledge, lab, list, on_host, reactions, read_on, refusal_on, refused,
        LabV1, PlanV1, TestResult,
    },
    refusals::{changed_between_commands, gated_after},
    resource::installed_app,
};

#[tokio::test]
async fn pages_of_a_few_items_join_to_the_whole_lists() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let all = reactions(&lab.app, &lab.uri()).await?;
    let entries = knowledge(&lab.app, &lab.uri()).await?;
    assert_eq!(entries.len(), 6);

    let few = lab.changed(|gateway| {
        gateway.counterfactual.evidence.reactions = 25;
        gateway.counterfactual.evidence.knowledge_entries = 2;
    });
    let first = read_on(&few, &lab.uri()).await?;
    assert_eq!(list(&first["reactions"]).len(), 25);
    assert_eq!(list(&first["knowledge"]).len(), 2);
    assert_eq!(reactions(&few, &lab.uri()).await?, all);
    assert_eq!(knowledge(&few, &lab.uri()).await?, entries);

    // Each page holds one item however small its byte bound is.
    let small = lab.changed(|gateway| {
        gateway.counterfactual.evidence.answer_bytes = 1;
        gateway.counterfactual.evidence.knowledge_bytes = 1;
    });
    let first = read_on(&small, &lab.uri()).await?;
    assert_eq!(list(&first["reactions"]).len(), 1);
    assert_eq!(list(&first["knowledge"]).len(), 1);
    assert_eq!(knowledge(&small, &lab.uri()).await?, entries);

    assert_cursors(&few, &lab.uri()).await?;
    drop(lab);
    Ok(())
}

/// `cursor` with `field` in the place of its field `index`.
fn tampered(cursor: &str, index: usize, field: &str) -> String {
    cursor
        .split('.')
        .enumerate()
        .map(|(at, old)| if at == index { field } else { old })
        .collect::<Vec<_>>()
        .join(".")
}

/// The two cursors are independent, and each is stale once a Fork generation
/// or the redaction generation is no longer the one it was made under.
async fn assert_cursors(app: &Router, uri: &str) -> TestResult {
    let first = read_on(app, uri).await?;
    let next = first["next_cursor"].as_str().ok_or("a reaction cursor")?;
    let known = first["knowledge_next_cursor"].as_str();
    let known = known.ok_or("a knowledge cursor")?;

    let second = read_on(app, &format!("{uri}&cursor={next}")).await?;
    assert_eq!(second["knowledge"], first["knowledge"]);
    assert_ne!(second["reactions"], first["reactions"]);
    let later = read_on(app, &format!("{uri}&knowledge_cursor={known}")).await?;
    assert_eq!(later["reactions"], first["reactions"]);
    assert_ne!(later["knowledge"], first["knowledge"]);

    let conflict = |code| refused(StatusCode::CONFLICT, code, false);
    for (parameter, cursor) in [("cursor", next), ("knowledge_cursor", known)] {
        let forks = tampered(cursor, 3, &"0".repeat(64));
        let stale = format!("{uri}&{parameter}={forks}");
        assert_eq!(
            refusal_on(app, &stale).await?,
            conflict("mixed-fork-generation")
        );
        let redacted = tampered(cursor, 4, "999999");
        let stale = format!("{uri}&{parameter}={redacted}");
        assert_eq!(refusal_on(app, &stale).await?, conflict("append-conflict"));
    }
    assert_ne!(first["provenance"], Value::Null);
    Ok(())
}

/// Raise the redaction generation through the store the lab serves.
pub(super) async fn redact(lab: &LabV1) -> TestResult {
    on_host(&lab.gateway, |host| {
        host.raise_redaction_generation_for_test()
            .map_err(|error| format!("{error:?}"))
    })
    .await
}

/// Commit the generation after `at` through the store the lab serves, under
/// the records of `at`.
fn recommit(ports: &mut dyn CounterfactualHostPortsV1, at: ForkGenerationV1) -> Result<(), String> {
    let told = |error: CounterfactualStoreErrorV1| format!("{error:?}");
    let basis = ports.current_counterfactual_basis(at.fork).map_err(told)?;
    let receipt = ports.committed_generation_receipt(at).map_err(told)?;
    let digest = receipt.ok_or("no receipt")?.frontier_digest();
    let bytes = ports.read_generation_artifact(at, digest).map_err(told)?;
    let bytes = bytes.ok_or("no frontier")?;
    let frontier = RecomputationFrontierBytesV1::try_from_canonical(bytes).map_err(told)?;
    let fork = at.fork.inner().to_bytes();
    let head = basis.fork_logical_head;
    let tick = 100;
    let fields = [
        id_field([1; 16]),
        hash_field(frontier.plan_digest()),
        id_field(fork),
        uint(at.generation),
        uint(at.generation.saturating_add(1)),
        hash_field(frontier.digest()),
        invalidation_middle(),
        vec![0x83],
        id_field(fork),
        uint(head.as_u64()),
        uint(tick),
    ]
    .concat();
    let invalidation =
        SuffixInvalidationBytesV1::try_from_canonical(invalidation_frame(&fields, 0))
            .map_err(told)?;
    let drafts =
        PipelineDraftBatchV1::try_new(vec![draft(1)]).map_err(|error| format!("{error:?}"))?;
    let command = CounterfactualInvalidationCommandV1::try_new(CounterfactualInvalidationInputV1 {
        fork: at.fork,
        fork_logical_head: head,
        trust_epoch: basis.facts.trust_epoch,
        revocation_epoch: basis.facts.revocation_epoch,
        erasure_epoch: basis.facts.erasure_epoch,
        frontier,
        invalidation,
        invalid_artifacts: Vec::new(),
        evictions: Vec::new(),
        first_tick: tick,
        first_tick_drafts: drafts,
        declared_observation_digest: Hash::from_bytes([9; 32]),
    })
    .map_err(told)?;
    match ports.commit_counterfactual_invalidation(&command) {
        Ok(CounterfactualInvalidationOutcomeV1::Committed(_)) => Ok(()),
        other => Err(format!("{other:?}")),
    }
}

#[tokio::test]
async fn a_cursor_is_stale_once_the_store_is_redacted() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let first = lab.read(&lab.uri()).await?;
    let next = first["next_cursor"].as_str().ok_or("a reaction cursor")?;
    redact(&lab).await?;
    assert_eq!(
        refusal_on(&lab.app, &format!("{}&cursor={next}", lab.uri())).await?,
        refused(StatusCode::CONFLICT, "append-conflict", false)
    );
    // A read that begins now is pinned to the new generation.
    lab.read(&lab.uri()).await?;
    drop(lab);
    Ok(())
}

/// What a read refuses once the store holds a Fork at another generation
/// than its result records.
fn mixed_generation() -> (StatusCode, Value, Value) {
    refused(StatusCode::CONFLICT, "mixed-fork-generation", false)
}

/// Commit a later generation on the Fork of `member`, which `answer` lists.
/// Nothing in this server commits again on a Fork that has its result, so this
/// stands for an outside change of its store.
async fn commit_again(lab: &LabV1, answer: &Value, member: u8) -> TestResult {
    let at = ForkGenerationV1 {
        fork: fork_timeline(lab, member)?,
        generation: answer["forks"][usize::from(member)]["fork_generation"]
            .as_u64()
            .ok_or("the Fork has a generation")?,
    };
    on_host(&lab.gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| {
                commands.with_counterfactual_store(at.fork, |ports| recommit(ports, at))
            })
            .map_err(|error| format!("{error:?}"))?
    })
    .await
}

#[tokio::test]
async fn a_fork_that_has_a_later_generation_is_a_mixed_generation() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let first = lab.read(&lab.uri()).await?;
    let next = first["next_cursor"].as_str().ok_or("a reaction cursor")?;
    commit_again(&lab, &first, 1).await?;
    for uri in [format!("{}&cursor={next}", lab.uri()), lab.uri()] {
        let answer = refusal_on(&lab.app, &uri).await?;
        assert_eq!(answer, mixed_generation(), "{uri}");
    }
    drop(lab);
    Ok(())
}

/// No Fork is read when its profile is not installed, so only the check of the
/// recorded generations can refuse the first page.
#[tokio::test]
async fn an_unchecked_fork_that_has_a_later_generation_is_a_mixed_generation() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let mut other = lab.installed.clone();
    other.bindings.execution_profile.profile_digest = [0x55; 32];
    let app = installed_app(&lab, other);
    let first = read_on(&app, &lab.uri()).await?;
    commit_again(&lab, &first, 1).await?;
    let answer = refusal_on(&app, &lab.uri()).await?;
    assert_eq!(answer, mixed_generation());
    drop(lab);
    Ok(())
}

/// The store commands of the second round of checks: the preview, the claim
/// and the pins.
const SECOND_ROUND: usize = 3;

/// Every Fork read has passed when the generation changes, so only the last
/// check of the recorded generations can refuse the page.
#[tokio::test]
async fn a_generation_committed_after_the_forks_were_read_is_a_mixed_generation() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let uri = lab.uri();
    // A gate that holds nothing counts the store commands of one read.
    let (gate, app) = gated_after(&lab, usize::MAX);
    let first = read_on(&app, &uri).await?;
    let commands = (usize::MAX - 1).saturating_sub(gate.pass.load(Ordering::SeqCst));
    let (gate, app) = gated_after(&lab, commands.saturating_sub(SECOND_ROUND));
    let change = commit_again(&lab, &first, 0);
    let answer = changed_between_commands(&gate, refusal_on(&app, &uri), change).await?;
    assert_eq!(answer, mixed_generation());
    drop(lab);
    Ok(())
}

//! The pages of one read, and the cursors of a read that no longer holds.

use axum::{http::StatusCode, Router};
use pos_core::ErasureProtectedOperationV1;
use rusqlite::Connection;
use serde_json::Value;

use super::lab::{
    fork_timeline, knowledge, lab, list, on_host, reactions, read_on, refusal_on, refused, LabV1,
    PlanV1, TestResult,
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

/// Change the lab's store as another process would, and let its host take the
/// change.
async fn write(lab: &LabV1, statement: &str, parameters: &[&str]) -> TestResult {
    let store = Connection::open(lab.path()?)?;
    let changed = store.execute(statement, rusqlite::params_from_iter(parameters))?;
    assert_eq!(changed, 1, "{statement}");
    drop(store);
    // The host reads nothing over a store that another connection changed
    // until its next protected effect, which takes the new baseline.
    let parent = lab.parent;
    on_host(&lab.gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| {
                let read = ErasureProtectedOperationV1::Read;
                commands.with_protected_effect_fence(parent, read, &mut |_| {})
            })
            .map_err(|error| format!("{error:?}"))
    })
    .await
}

/// Raise the redaction generation of the lab's store.
pub(super) async fn redact(lab: &LabV1) -> TestResult {
    let statement = "INSERT INTO erasure_redaction_generation (singleton, generation)
         VALUES (1, 1)
         ON CONFLICT (singleton) DO UPDATE SET generation = generation + 1";
    write(lab, statement, &[]).await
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

/// The second Fork's nodes are on no first page, so only the check of the
/// Fork generations sees the change.
#[tokio::test]
async fn a_fork_that_has_a_later_generation_is_a_mixed_generation() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let first = lab.read(&lab.uri()).await?;
    let next = first["next_cursor"].as_str().ok_or("a reaction cursor")?;
    let fork = fork_timeline(&lab, 1)?.to_string();
    let statement = "UPDATE counterfactual_forks SET generation = generation + 1
         WHERE fork_id = ?1";
    write(&lab, statement, &[&fork]).await?;
    let stale = refused(StatusCode::CONFLICT, "mixed-fork-generation", false);
    for uri in [format!("{}&cursor={next}", lab.uri()), lab.uri()] {
        assert_eq!(refusal_on(&lab.app, &uri).await?, stale, "{uri}");
    }
    drop(lab);
    Ok(())
}

//! The pages of one read, and the cursors of a read that no longer holds.

use axum::{http::StatusCode, Router};
use serde_json::Value;

use super::lab::{
    knowledge, lab, list, reactions, read_on, refusal_on, refused, PlanV1, TestResult,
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

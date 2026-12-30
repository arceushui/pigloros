//! What the person key of a preview's revisions lets the evidence say.

use std::sync::Arc;

use axum::http::StatusCode;
use pos_core::{
    EntityId, GatewayRevisionKindV1, ResidentKeyFilePortV1, ResidentKeyRemovalErrorV1,
    ResidentPersonKeyRemovalV1, ResidentPersonRowErrorV1, ResidentPersonRowKeyV1, TimelineId,
};
use serde_json::{json, Value};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::lab::{lab, list, on_host, refusal_on, refused, LabV1, PlanV1, TestResult};
use crate::executor::decision_preview::tests::{actor, erase};

/// A key file that can open no row.
struct UnreadableKeyFile;

impl ResidentKeyFilePortV1 for UnreadableKeyFile {
    fn remove_person_key(
        &self,
        _: &ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1> {
        Ok(())
    }

    fn seal_person_row(
        &self,
        _: &ResidentPersonRowKeyV1,
        _: &[u8],
    ) -> Result<Vec<u8>, ResidentPersonRowErrorV1> {
        Err(ResidentPersonRowErrorV1::Unavailable)
    }

    fn open_person_row(
        &self,
        _: &ResidentPersonRowKeyV1,
        _: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ResidentPersonRowErrorV1> {
        Err(ResidentPersonRowErrorV1::Unavailable)
    }
}

/// The evidence of the preview alone and with its ensemble.
async fn both(lab: &LabV1) -> TestResult<[Value; 2]> {
    let alone = lab.read(&lab.alone()).await?;
    let forks = lab.read(&lab.uri()).await?;
    Ok([alone, forks])
}

/// `answer` without its cursors, which also pin what the store has redacted.
fn without_cursors(mut answer: Value) -> Value {
    answer["next_cursor"] = Value::Null;
    answer["knowledge_next_cursor"] = Value::Null;
    answer
}

/// Erase the lab's two input revisions.
async fn erase_inputs(lab: &LabV1) -> TestResult {
    let inputs = [
        (
            GatewayRevisionKindV1::Preference,
            lab.request.preference.clone(),
        ),
        (
            GatewayRevisionKindV1::OptionSpec,
            lab.request.option_spec.clone(),
        ),
    ];
    on_host(&lab.gateway, move |host| {
        inputs.iter().try_for_each(|(kind, reference)| {
            erase(host, *kind, reference).map_err(|error| error.to_string())
        })
    })
    .await
}

/// The preview's evidence alone, which still answers, and the refusal of the
/// evidence with its ensemble, whose Forks' Events are sealed under the key.
async fn after_the_key(lab: &LabV1) -> TestResult<(Value, (StatusCode, Value, Value))> {
    let alone = lab.read(&lab.alone()).await?;
    let forks = refusal_on(&lab.app, &lab.uri()).await?;
    Ok((without_cursors(alone), forks))
}

/// Erased revisions withhold the reactions of the preview alone, while the
/// Forks' own records are whole, so they are still listed.
#[tokio::test]
async fn erased_revisions_withhold_the_preview_and_leave_its_forks_listed() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    for answer in both(&lab).await? {
        assert_eq!(answer["claims"]["replay_claim"], "exact");
        assert_eq!(answer["availability"]["withheld"], json!([]));
    }
    erase_inputs(&lab).await?;
    let [alone, forks] = both(&lab).await?;
    for answer in [&alone, &forks] {
        assert_eq!(
            answer["claims"]["replay_claim"],
            "unverifiable-artifacts-missing"
        );
    }
    assert_eq!(
        alone["availability"]["withheld"],
        json!([{"member": "/reactions", "reason": "deleted"}])
    );
    assert_eq!(forks["availability"]["withheld"], json!([]));
    assert_eq!(list(&forks["reactions"]).len(), 60);
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_revision_whose_person_key_is_not_active_reads_as_an_erased_one() -> TestResult {
    let keyed = lab(PlanV1::default()).await?;
    let person = actor()?;
    for answer in both(&keyed).await? {
        assert_eq!(answer["claims"]["replay_claim"], "exact");
        assert_eq!(answer["availability"]["withheld"], json!([]));
    }

    on_host(&keyed.gateway, move |host| {
        host.pend_test_person_key(person)
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    let pending = after_the_key(&keyed).await?;

    on_host(&keyed.gateway, move |host| {
        host.destroy_test_person_key(person)
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    let destroyed = after_the_key(&keyed).await?;

    erase_inputs(&keyed).await?;
    let erased = after_the_key(&keyed).await?;

    // Neither answer says which state the key is in, or that no input was erased.
    assert_eq!(pending, erased);
    assert_eq!(destroyed, erased);
    let (alone, forks) = pending;
    assert_eq!(
        alone["claims"]["replay_claim"],
        "unverifiable-artifacts-missing"
    );
    assert_eq!(
        alone["availability"]["withheld"],
        json!([{"member": "/reactions", "reason": "deleted"}])
    );
    assert_eq!(forks, refused(StatusCode::GONE, "deleted", false));
    // The preview alone says what it says of erased inputs under an active key.
    let active = lab(PlanV1::default()).await?;
    erase_inputs(&active).await?;
    let under_active = active.read(&active.alone()).await?;
    for member in ["claims", "availability", "reactions"] {
        assert_eq!(alone[member], under_active[member], "{member}");
    }
    drop((keyed, active));
    Ok(())
}

/// A key that cannot be read says nothing about erasure.
#[tokio::test]
async fn a_revision_whose_person_key_cannot_be_read_is_unavailable() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    on_host(&lab.gateway, |host| {
        host.bind_resident_key_file(Arc::new(UnreadableKeyFile));
        Ok(())
    })
    .await?;
    let unavailable = refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily-unavailable",
        true,
    );
    for uri in [lab.alone(), lab.uri()] {
        let answer = refusal_on(&lab.app, &uri).await?;
        assert_eq!(answer, unavailable, "{uri}");
    }
    drop(lab);
    Ok(())
}

/// A room that an erasure froze: the preview reads as degraded and answers
/// alone without Plugins, and the read with the ensemble is deleted.
#[tokio::test]
async fn an_erased_room_withholds_its_plugins_and_ends_the_ensemble_read() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let name = format!(
        "scenario-room/{}",
        EntityId::from_ulid(lab.request.scenario_room.id)
    );
    let room = rusqlite::Connection::open(lab.path()?)?.query_row(
        "SELECT id FROM timelines WHERE name = ?1",
        [name],
        |row| row.get::<_, String>(0),
    )?;
    let room = TimelineId::from_ulid(Ulid::from_string(&room)?);
    assert_ne!(lab.read(&lab.alone()).await?["plugins"], json!([]));
    on_host(&lab.gateway, move |host| {
        host.freeze_timeline_for_test(room);
        Ok(())
    })
    .await?;
    let alone = lab.read(&lab.alone()).await?;
    assert_eq!(alone["plugins"], json!([]));
    assert_eq!(
        alone["availability"]["withheld"],
        json!([{"member": "/reactions", "reason": "deleted"}])
    );
    let deleted = refused(StatusCode::GONE, "deleted", false);
    assert_eq!(refusal_on(&lab.app, &lab.uri()).await?, deleted);
    // With no installed EPF1 no later check reads the room.
    let unprofiled = lab.changed(|gateway| gateway.decision_previews.installed = None);
    assert_eq!(refusal_on(&unprofiled, &lab.uri()).await?, deleted);
    drop(lab);
    Ok(())
}

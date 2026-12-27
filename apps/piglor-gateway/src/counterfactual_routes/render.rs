//! The JSON of the admission receipt, the Fork and the Ensemble.

use serde_json::{json, Value};

use super::{CounterfactualReceiptV1, EnsembleResourceV1, ForkResourceV1};
use crate::{
    decision_preview::route::availability_json,
    executor::counterfactual::{
        read_models::{CounterfactualResourceV1, EnsembleForkViewV1, ForkMemberViewV1},
        records::{CounterfactualKindV1, FailureV1},
    },
};

const ADMISSION_RECEIPT_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:admission-receipt";
const FORK_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:fork";
const ENSEMBLE_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:ensemble";

/// `digest` in lower-case hex.
fn hex(digest: [u8; 32]) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

/// The `202` admission receipt of `receipt`.
///
/// Its request, operation and resource are the claim Event's ID.
pub(super) fn receipt_json(receipt: &CounterfactualReceiptV1) -> Value {
    let id = receipt.claim_event_id.to_string();
    let collection = match receipt.kind {
        CounterfactualKindV1::Fork => "forks",
        CounterfactualKindV1::Ensemble => "ensembles",
    };
    json!({
        "schema_id": ADMISSION_RECEIPT_SCHEMA_ID,
        "request_id": id,
        "operation_id": id,
        "state": "admitted",
        "operation_url": format!("/v1/{collection}/{id}"),
        "idempotency_key_digest": hex(receipt.idempotency_key_digest),
        "bound_inputs": {
            "preview": hex(receipt.preview_digest),
            "request": hex(receipt.request_digest),
            "execution_profile": hex(receipt.profile_digest),
        },
    })
}

/// The EPF1 of the claim, or that it is no longer installed.
fn execution_profile_json(resource: &CounterfactualResourceV1, installed: bool) -> Value {
    if installed {
        json!({
            "profile_kind": "epf1",
            "state": "installed",
            "profile_id": resource.claim.profile_id,
            "profile_digest": hex(resource.claim.profile_digest),
        })
    } else {
        json!({"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"})
    }
}

/// The members a Fork and an Ensemble share.
fn resource_json(schema_id: &str, resource: &CounterfactualResourceV1, installed: bool) -> Value {
    let mode = &resource.mode_profile;
    let cut = &resource.claim.parent_cut;
    json!({
        "schema_id": schema_id,
        "id": resource.claim_event_id.to_string(),
        "generation": resource.generation,
        "provenance": {
            "digest": hex(resource.provenance_digest),
            "origin": "host-derived",
        },
        "mode_profile": {
            "profile_kind": "gateway-mode-v1",
            "mode_profile_id": mode.profile.as_str(),
            "mode": mode.profile.mode(),
            "mode_profile_digest": hex(mode.digest),
            "binding_epoch": mode.binding_epoch.get(),
        },
        "execution_profile": execution_profile_json(resource, installed),
        "availability": availability_json(&[]),
        "preview_id": resource.claim.preview_id.to_string(),
        "parent_cut": {"timeline_id": cut.timeline_id.to_string(), "seq": cut.seq},
        "horizon_ticks": resource.claim.horizon_ticks,
        "replay_claim": resource.replay_claim.as_str(),
        "tier": resource.tier,
        "people_after_cut": resource.people_after_cut,
    })
}

fn failure_json(failure: Option<&FailureV1>) -> Value {
    failure.map_or(
        Value::Null,
        |failure| json!({"code": failure.code, "retryable": failure.retryable}),
    )
}

/// The members of one Fork, as a Fork and as an Ensemble's Fork.
fn member_json(member: &ForkMemberViewV1) -> Value {
    json!({
        "label": member.label,
        "state": member.state.as_str(),
        "timeline_id": member.timeline_id.map(|id| id.to_string()),
        "fork_generation": member.fork_generation,
        "recomputed_through_tick": member.recomputed_through_tick,
        "failure": failure_json(member.failure.as_ref()),
        "counterfactual_claim": member.counterfactual_claim,
    })
}

/// `base` with every member of the object `added`.
fn joined(mut base: Value, added: Value) -> Value {
    if let (Value::Object(base), Value::Object(added)) = (&mut base, added) {
        base.extend(added);
    }
    base
}

/// The `Fork` resource.
pub(super) fn fork_json(fork: &ForkResourceV1) -> Value {
    let view = &fork.view;
    let resource = resource_json(FORK_SCHEMA_ID, &view.resource, fork.installed);
    let correlation_id = format!("{:032x}", u128::from_be_bytes(view.correlation_id));
    let correlated = joined(resource, json!({"correlation_id": correlation_id}));
    joined(correlated, member_json(&view.member))
}

/// One Fork of an Ensemble at `ordinal`.
fn ensemble_fork_json((ordinal, fork): (usize, &EnsembleForkViewV1)) -> Value {
    joined(
        member_json(&fork.member),
        json!({
            "ordinal": ordinal,
            "condition": fork.condition.as_str(),
            "condition_index": fork.condition_index,
            "replicate_index": fork.replicate_index,
            "control_check": fork.control_check,
        }),
    )
}

/// The `Ensemble` resource.
pub(super) fn ensemble_json(ensemble: &EnsembleResourceV1) -> Value {
    let view = &ensemble.view;
    let forks: Vec<_> = view
        .forks
        .iter()
        .enumerate()
        .map(ensemble_fork_json)
        .collect();
    joined(
        resource_json(ENSEMBLE_SCHEMA_ID, &view.resource, ensemble.installed),
        json!({
            "state": view.state.as_str(),
            "forks": forks,
            "counterfactual_claim": view.counterfactual_claim,
        }),
    )
}

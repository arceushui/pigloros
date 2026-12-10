//! A quarantined consent authority refuses every Gateway consent issuance.

use std::error::Error;

use axum::{http::StatusCode, response::IntoResponse};
use pos_core::{
    ConsentAuthorityErrorV1, ConsentCodecError, ConsentGrantPolicyV1, ConsentRevokedV1, EntityId,
    MODALITY_LOCATION,
};
use pos_store::{open_store, StoreConfig};

use crate::{Gateway, GatewayError};

type Check = Result<(), Box<dyn Error>>;

fn grant(grant_seq: u64) -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        purpose_digest: [0; 32],
        modalities: MODALITY_LOCATION,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 0,
        expiry_secs: 0,
        grant_seq,
    }
}

fn gateway() -> Result<Gateway, Box<dyn Error>> {
    Ok(Gateway::new(open_store(StoreConfig::Memory)?))
}

fn is_quarantined(error: &GatewayError) -> bool {
    matches!(
        error,
        GatewayError::ConsentAuthority(ConsentAuthorityErrorV1::Quarantined)
    )
}

async fn granted(gateway: &Gateway) -> Result<(String, ConsentRevokedV1), Box<dyn Error>> {
    let created = gateway.create_timeline("quarantine", None).await?;
    let token = gateway.record_grant_for_test(created.id(), &grant(1));
    let timeline = created.id().to_string();
    let revocation = ConsentRevokedV1 {
        subject_id: token.subject_id(),
        grantee_id: token.grantee_id(),
        grant_seq: token.grant_seq(),
        fence_seq: 1,
    };
    Ok((timeline, revocation))
}

#[tokio::test]
async fn a_serving_authority_issues_a_revocation() -> Check {
    let gateway = gateway()?;
    let (timeline, revocation) = granted(&gateway).await?;
    gateway
        .issue_consent_revocation(&timeline, revocation)
        .await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn a_quarantined_authority_refuses_a_consent_revocation() -> Check {
    let gateway = gateway()?;
    let (timeline, revocation) = granted(&gateway).await?;
    gateway
        .consent_authority
        .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
    let refused = gateway
        .issue_consent_revocation(&timeline, revocation)
        .await
        .err()
        .ok_or("a quarantined authority issued a revocation")?;
    assert!(is_quarantined(&refused));
    drop(gateway);
    Ok(())
}

fn invalid_revocation(revocation: &ConsentRevokedV1) -> ConsentRevokedV1 {
    ConsentRevokedV1 {
        fence_seq: 0,
        ..revocation.clone()
    }
}

fn is_field_out_of_bounds(error: &GatewayError) -> bool {
    matches!(
        error,
        GatewayError::ConsentCodec(ConsentCodecError::FieldOutOfBounds)
    )
}

#[tokio::test]
async fn a_serving_authority_reports_an_invalid_revocation_as_a_codec_error() -> Check {
    let gateway = gateway()?;
    let (timeline, revocation) = granted(&gateway).await?;
    let refused = gateway
        .issue_consent_revocation(&timeline, invalid_revocation(&revocation))
        .await
        .err()
        .ok_or("an invalid revocation was issued")?;
    assert!(is_field_out_of_bounds(&refused));
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn a_quarantined_authority_refuses_an_invalid_revocation_as_quarantined() -> Check {
    let gateway = gateway()?;
    let (timeline, revocation) = granted(&gateway).await?;
    gateway
        .consent_authority
        .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
    let refused = gateway
        .issue_consent_revocation(&timeline, invalid_revocation(&revocation))
        .await
        .err()
        .ok_or("a quarantined authority issued an invalid revocation")?;
    assert!(is_quarantined(&refused));
    drop(gateway);
    Ok(())
}

#[test]
fn the_quarantine_refusal_is_a_temporary_unavailability() {
    let response =
        GatewayError::ConsentAuthority(ConsentAuthorityErrorV1::Quarantined).into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn a_quarantined_validation_is_a_temporary_unavailability() {
    let response = GatewayError::Consent(pos_core::ConsentError::Quarantined).into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn a_busy_consent_authority_is_a_retryable_unavailability() {
    let response = GatewayError::ConsentAuthority(ConsentAuthorityErrorV1::Busy).into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

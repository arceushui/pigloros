use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::IntoResponse,
};
use piglor_gateway::{router, AppState, Gateway, GatewayError, LedgerWriteMode, OwnTracksOwnerKey};
use pos_core::erasure::target_closure_digest;
use pos_core::{
    destruction_command_reference, CoreError, ErasureAcknowledgementProvenanceV1,
    ErasureAdministrativeResolutionV1, ErasureApplicabilityDecisionV1, ErasureArtifactClassV1,
    ErasureAtomicFreezeAdmissionInputV1, ErasureAtomicFreezeAdmissionV1,
    ErasureAtomicFreezeResultV1, ErasureAuthorizationDecisionV1, ErasureCorrectionProvenanceV1,
    ErasureDestructionCommandV1, ErasureErrorV1, ErasureForkAdmissionInputV1,
    ErasureForkScopeRequirementV1, ErasureFreezeAdmissionEvidenceInputV1,
    ErasureFreezeAdmissionEvidenceV1, ErasureFreezeApplicabilityRowV1,
    ErasureFreezeAuthorizationEvidenceInputV1, ErasureFreezeAuthorizationEvidenceV1,
    ErasureInventoryCategoryV1, ErasureKeyRoleV1, ErasureLifecycleV1, ErasureObligationInputV1,
    ErasureObligationSetInputV1, ErasureObligationSetV1, ErasureObligationV1,
    ErasureReceiptInputV1, ErasureReferenceV1, ErasureRequestInputV1, ErasureRequestV1,
    ErasureRequiredTargetV1, ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1,
    ErasureScopeExtensionInputV1, ErasureScopeExtensionV1, ErasureScopeV1,
    ErasureStateTransitionV1, ErasureVerifiedTopologyObservationV1, TimelineId,
};
use pos_runtime::{
    ErasureAuthorityReadViewV1, ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1,
    ErasureExecutionHostV1,
};
use pos_store::StoreConfig;
use std::collections::BTreeMap;
use std::sync::Arc;
use tower::ServiceExt;

const fn reference(value: u8) -> ErasureReferenceV1 {
    ErasureReferenceV1::from_digest([value; 32])
}

fn persistence_request() -> Result<ErasureRequestV1, ErasureErrorV1> {
    ErasureRequestV1::new(ErasureRequestInputV1 {
        request: reference(1),
        subject: reference(2),
        scope: ErasureScopeV1::PrivateSubjectData,
        selectors: vec![reference(3)],
        requester: reference(4),
        authorization: reference(5),
        policy: reference(6),
        request_position: 9,
        horizon_position: 20,
        provenance: reference(7),
    })
}

const fn persistence_target() -> ErasureRequiredTargetV1 {
    ErasureRequiredTargetV1 {
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        artifact_digest: reference(10),
        key_role: ErasureKeyRoleV1::DataEncryption,
        key_digest: reference(11),
        replica_set: reference(12),
        replica_id: reference(13),
    }
}

fn obligation(
    request: ErasureReferenceV1,
    target: ErasureRequiredTargetV1,
) -> Result<ErasureObligationV1, ErasureErrorV1> {
    ErasureObligationV1::new(ErasureObligationInputV1 {
        category: ErasureInventoryCategoryV1::Artifact,
        target,
        owner: target.replica_id,
        command_identity: destruction_command_reference(request, target),
    })
}

#[derive(Clone, Copy)]
struct FreezeEvidenceFixtureInput<'a> {
    request: ErasureReferenceV1,
    scope_commitment: ErasureReferenceV1,
    obligation_set: &'a ErasureObligationSetV1,
    targets: &'a [ErasureRequiredTargetV1],
    obligations: &'a [ErasureObligationV1],
    freeze_position: u64,
    evidence: &'a [u8],
}

fn freeze_evidence_fixture(
    input: FreezeEvidenceFixtureInput<'_>,
) -> Result<
    (
        ErasureFreezeAdmissionEvidenceV1,
        ErasureFreezeAuthorizationEvidenceV1,
    ),
    ErasureErrorV1,
> {
    let owners_by_obligation = input
        .obligations
        .iter()
        .map(|obligation| {
            (
                (obligation.category(), obligation.target()),
                obligation.owner(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut applicability_matrix = Vec::with_capacity(
        input
            .targets
            .len()
            .saturating_mul(ErasureInventoryCategoryV1::CANONICAL.len()),
    );
    for category in ErasureInventoryCategoryV1::CANONICAL {
        for (target_index, target) in input.targets.iter().enumerate() {
            let owner = owners_by_obligation.get(&(category, *target)).copied();
            applicability_matrix.push(ErasureFreezeApplicabilityRowV1::new(
                category,
                target_index as u64,
                if owner.is_some() {
                    ErasureApplicabilityDecisionV1::Applicable
                } else {
                    ErasureApplicabilityDecisionV1::Inapplicable
                },
                owner,
            )?);
        }
    }
    let admission_input = ErasureFreezeAdmissionEvidenceInputV1 {
        request: input.request,
        scope_commitment: input.scope_commitment,
        obligation_set: input.obligation_set.reference(),
        applicability_matrix,
        freeze_position: input.freeze_position,
        policy: input.obligation_set.policy(),
        trust: input.obligation_set.trust(),
        authorization_provenance: reference(0),
    };
    let provisional = ErasureFreezeAdmissionEvidenceV1::new(admission_input.clone())?;
    let authorization =
        ErasureFreezeAuthorizationEvidenceV1::new(ErasureFreezeAuthorizationEvidenceInputV1 {
            admission_body_digest: provisional.authorization_body_digest()?,
            policy: input.obligation_set.policy(),
            trust: input.obligation_set.trust(),
            evidence: input.evidence.to_vec(),
        })?;
    let admission = ErasureFreezeAdmissionEvidenceV1::new(ErasureFreezeAdmissionEvidenceInputV1 {
        authorization_provenance: authorization.reference(),
        ..admission_input
    })?;
    Ok((admission, authorization))
}

#[derive(Default)]
struct HealthAuthority;

impl ErasureCoordinatorAuthorityV1 for HealthAuthority {
    fn validate_freeze_authorization_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        admission: &ErasureFreezeAdmissionEvidenceV1,
        authorization: &ErasureFreezeAuthorizationEvidenceV1,
    ) -> Result<(), ErasureErrorV1> {
        authorization.verify_admission_body_binding(admission)
    }

    fn validate_scope_extension_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_administrative_resolution_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_attempt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &pos_core::ErasureRequestV1,
        _admission: &pos_core::ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_acknowledgement_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &pos_core::ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_receipt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _attempt: &pos_core::ErasureRetryAdmissionV1,
        _receipt: &pos_core::ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn verified_topology_observation(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        manifest_digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        Ok(Some(ErasureVerifiedTopologyObservationV1::new(
            manifest_digest,
            Vec::new(),
            Vec::new(),
        )))
    }

    fn authenticate(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_authorization(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _provenance: ErasureReferenceV1,
        decision: ErasureAuthorizationDecisionV1,
    ) -> Result<(), ErasureErrorV1> {
        (decision == ErasureAuthorizationDecisionV1::Authorized)
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn admit_corrected_submission(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
        _correction: &ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_atomic_freeze(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        requested: &ErasureStateTransitionV1,
    ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
        let target = persistence_target();
        let targets = vec![target];
        let obligations = vec![obligation(request, target)?];
        let obligation_set = ErasureObligationSetV1::new(ErasureObligationSetInputV1 {
            request,
            obligations: obligations
                .iter()
                .map(pos_core::ErasureObligationV1::reference)
                .collect(),
            policy: reference(6),
            trust: reference(8),
        })?;
        let scope = ErasureScopeCommitmentInputV1 {
            request,
            scope_members: vec![reference(9)],
            scope_timeline_ids: Vec::new(),
            target_closure: target_closure_digest(&targets),
            lineage_rule: Some(reference(100)),
        };
        let scope_commitment = ErasureScopeCommitmentV1::new(scope.clone())?;
        let freeze_position = requested
            .freeze_position
            .ok_or(ErasureErrorV1::ScopeInvalid)?;
        let evidence = requested.provenance.digest();
        let (freeze_admission_evidence, freeze_authorization_evidence) =
            freeze_evidence_fixture(FreezeEvidenceFixtureInput {
                request,
                scope_commitment: scope_commitment.reference(),
                obligation_set: &obligation_set,
                targets: &targets,
                obligations: &obligations,
                freeze_position,
                evidence: &evidence,
            })?;
        ErasureAtomicFreezeAdmissionV1::new(ErasureAtomicFreezeAdmissionInputV1 {
            targets,
            scope,
            obligations,
            obligation_set,
            freeze_position,
            freeze_admission_evidence,
            freeze_authorization_evidence,
        })
        .map(|admission| ErasureAtomicFreezeResultV1::Admitted(Box::new(admission)))
    }

    fn admit_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_fork_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
        _input: &ErasureForkAdmissionInputV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn resolve_fork_child_scope(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _parent: TimelineId,
        _child: &pos_core::TimelineMeta,
    ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
        Ok(reference(19))
    }

    fn resolve_fork_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        requirement: ErasureForkScopeRequirementV1,
        input: &ErasureForkAdmissionInputV1,
    ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
        ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
            request: requirement.request(),
            scope_commitment: requirement.scope_commitment(),
            fork: input.child_scope,
            child_timeline: input.child.id,
            lineage_rule: requirement.lineage_rule(),
            predecessor_extension: requirement.predecessor_extension(),
            admission_provenance: reference(20),
        })
    }

    fn admit_administrative_resolution(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn dispatch_destruction(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _commands: &[ErasureDestructionCommandV1],
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_attempt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        admission: &pos_core::ErasureRetryAdmissionV1,
    ) -> Result<pos_core::ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
        Ok(pos_core::ErasureAttemptQuotaReservationV1::new(
            admission.reference(),
            reference(50),
        ))
    }

    fn admit_acknowledgement(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_receipt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _input: &ErasureReceiptInputV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }
}

const fn freeze_transition() -> ErasureStateTransitionV1 {
    ErasureStateTransitionV1 {
        lifecycle: ErasureLifecycleV1::AccessFrozen,
        freeze_position: Some(10),
        pending_owners: Vec::new(),
        failed_owners: Vec::new(),
        acknowledged_targets: Vec::new(),
        replay_claim: pos_core::ErasureReplayClaimV1::Exact,
        provenance: reference(11),
    }
}

#[tokio::test]
async fn host_owned_gateway_covers_store_boundary(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let gateway = Gateway::unprotected_for_harness(host)?;
    let timeline = gateway.create_timeline("shared-gate", None).await?;
    assert!(gateway
        .read_events_page(&timeline.id().to_string(), 0, 1)
        .await?
        .events
        .is_empty());

    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn harness_shutdown_closes_the_store() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let gateway = Gateway::unprotected_for_harness(host)?;

    gateway.shutdown_for_harness().await?;
    assert!(gateway.shutdown_for_harness().await.is_err());
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn recovered_access_frozen_gateway_health_is_payload_free(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("gateway.db");
    let config = || StoreConfig::Sqlite {
        path: path.to_string_lossy().into_owned(),
    };
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(HealthAuthority);
    let composition = ErasureCoordinatorCompositionV1::new(authority, reference(30))?;
    let request = persistence_request()?;
    let mut initial = ErasureExecutionHostV1::open_gateway_with_authority(
        config(),
        &composition,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    {
        let mut commands = initial.command_sender()?;
        commands.submit_erasure_request(request.clone(), request.provenance())?;
        commands.authorize_erasure_request(request.reference(), reference(32))?;
        commands.freeze_access(request.reference(), &freeze_transition())?;
    }
    {
        let mut reads = initial.read_sender()?;
        let history = reads
            .erasure_state_history(request.reference())?
            .ok_or("initial AccessFrozen state was not persisted")?;
        assert_eq!(history[0].lifecycle(), ErasureLifecycleV1::AccessFrozen);
    }
    drop(initial);

    let mut recovered = ErasureExecutionHostV1::open_gateway_with_authority(
        config(),
        &composition,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    {
        let mut reads = recovered.read_sender()?;
        let history = reads
            .erasure_state_history(request.reference())?
            .ok_or("recovered AccessFrozen state was not persisted")?;
        assert_eq!(history[0].lifecycle(), ErasureLifecycleV1::AccessFrozen);
    }
    let gateway = Gateway::unprotected_for_harness(recovered)?;
    let response = router(AppState {
        gateway: gateway.clone(),
        ledger_view: piglor_ledger::LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
    .oneshot(Request::builder().uri("/health").body(Body::empty())?)
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 4_096).await?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body)?,
        serde_json::json!({"ok": true})
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[test]
fn gateway_maps_erasure_store_errors_to_http_statuses() {
    let cases = [
        (CoreError::ErasureAccessFrozen, StatusCode::FORBIDDEN),
        (
            CoreError::TimelineNotFound(TimelineId::new()),
            StatusCode::NOT_FOUND,
        ),
        (
            CoreError::ErasureContainmentUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            CoreError::Storage("storage failure".to_owned()),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(
            GatewayError::Store(error).into_response().status(),
            expected
        );
    }
}

#[tokio::test]
async fn specialized_gate_gateway_constructors_bind_and_shutdown(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let geo_host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Memory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let geo_gateway = Gateway::unprotected_for_harness(geo_host)?;
    geo_gateway.shutdown().await?;
    drop(geo_gateway);

    let directory = tempfile::tempdir()?;
    let owner_key_path = directory.path().join("owner.key");
    std::fs::write(&owner_key_path, [7_u8; 32])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&owner_key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let owner_key = OwnTracksOwnerKey::load(&owner_key_path)?;

    assert!(pos_core::ErasureRecoveryLimitsV1::new(0, 1, 1).is_err());

    let mut owntracks_host = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::SqliteInMemory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let mode = piglor_gateway::mode_profile::bind_gateway_mode_v1(
        piglor_gateway::mode_profile::GatewayModeProfileIdV1::Local,
        piglor_gateway::mode_profile::GatewayServeCompositionV1 {
            tcp_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 8080)),
            owntracks_owner_key: Some(owner_key_path),
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: std::collections::BTreeSet::from([
                piglor_gateway::mode_profile::GatewayNetworkGrantV1::OwnTracks,
            ]),
        },
        &mut owntracks_host,
    )?;
    let owntracks_gateway =
        piglor_gateway::local_principal::local_gateway(owntracks_host, Some(&owner_key), &mode)?;
    owntracks_gateway.shutdown().await?;
    drop(owntracks_gateway);
    Ok(())
}

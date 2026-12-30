//! The counterfactual worker of a Gateway with resident keys: it reads no
//! claim while an erasure has to be repeated.

use tokio::sync::Notify;

use super::*;
use crate::counterfactual_service::tests::{markers_of, results_of, settles, until_marked};
use crate::counterfactual_service::{rebuild_counterfactual_state, CounterfactualWorkerTaskV1};
use crate::executor::counterfactual::claim_ports::store::tests::seed_claim_of;
use crate::executor::counterfactual::claim_ports::store::GatewayClaimStoreV1;
use crate::executor::counterfactual::claim_ports::StoredClaimV1;
use crate::executor::counterfactual::claim_records::ParentCheckV1;
use crate::executor::counterfactual::claim_run::{ClaimStorePortsV1 as _, HeldMemberV1};
use crate::executor::counterfactual::records::{MemberStateV1, TerminalMarkerV1};
use crate::local_erasure_composition::tests::{erasure_world_provisioned, principal};
use crate::local_fork_service::tests::served_managed_for_test;
use crate::local_principal::{
    LocalConsentDraftV1, LocalConsentGrantDraftV1, LocalPrincipalProvisionV1,
};

/// Long enough for a worker that is not held to have run its claims.
const SETTLE: Duration = Duration::from_millis(500);

impl Host {
    /// A switched-off host whose Principal holds a consent of the other actor.
    /// The worker answers for a claim only when the Principal has consents.
    fn consented() -> TestResult<Self> {
        let subject = other_actor()?;
        let grant = LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["fork".to_owned()],
            export_permitted: false,
            fork_permitted: true,
        };
        let consent = LocalConsentDraftV1 {
            subject,
            grantee: subject,
            grants: vec![grant],
        };
        let provision = LocalPrincipalProvisionV1::try_new_provisioned(
            &principal()?,
            [actor()?, subject],
            [
                GatewayOperationV1::CREATE_FORK,
                GatewayOperationV1::CREATE_TIMELINE,
                GatewayOperationV1::READ_EVENTS,
                GatewayOperationV1::REQUEST_ERASURE,
                GatewayOperationV1::READ_ERASURE,
            ],
            Some(&consent),
            None,
        )?;
        let local = GatewayModeProfileIdV1::Local;
        Self::hosting(erasure_world_provisioned(&provision, local)?)
    }

    /// A host whose database holds one open claim of each of `actors`, each
    /// written by the served host under its actor's person key, as a claim the
    /// Gateway admits is.
    async fn with_claims(actors: &[Ulid]) -> TestResult<(Self, Vec<StoredClaimV1>)> {
        let host = Self::consented()?;
        host.command(&["switch-on", &host.world.fixture.path])?;
        let seeded = {
            let serving = host.serve()?;
            let mut claims = Vec::new();
            for &actor in actors {
                serving.person_key(EntityId::from_ulid(actor)).await?;
                let claim = serving
                    .gateway
                    .store
                    .run_on_host(move |host| seed_claim_of(host, actor))
                    .await;
                claims.push(claim.ok().flatten().ok_or("the claim was not seeded")?);
            }
            serving.stop().await.map(|()| claims)
        };
        let claims = seeded?;
        Ok((host, claims))
    }

    /// Serve this host with its counterfactual worker, as the serve paths do.
    async fn serve_working(&self) -> TestResult<(Serving, CounterfactualWorkerTaskV1)> {
        let (gateway, started, mode) = self.composed(ResidentPlaceRunnerV1::default())?;
        // The rebuild, then the driver, then the worker.
        let (rebuilt, driver) = (
            rebuild_counterfactual_state(&gateway, &started, &mode).await?,
            LocalErasureDriverTaskV1::spawn_every(&gateway, started, TICK),
        );
        let worker = rebuilt.spawn(&driver);
        let app = router(state_of(&gateway));
        let serving = Serving {
            gateway,
            driver,
            app,
        };
        Ok((serving, worker))
    }
}

/// The member of `claim` has no Fork.
async fn assert_no_fork(gateway: &Gateway, claim: &StoredClaimV1) {
    let claim = Arc::new(claim.clone());
    let mut ports = GatewayClaimStoreV1::new(gateway, claim, ParentCheckV1::Skip);
    let held = ports.held_member(0).await;
    drop(ports);
    assert_eq!(held, Ok(HeldMemberV1::NoChild));
}

/// Nothing was written for any of `claims`: no marker, result or Fork.
async fn assert_untouched(gateway: &Gateway, claims: &[StoredClaimV1]) {
    assert_eq!(markers_of(gateway).await, Vec::new());
    for claim in claims {
        assert_eq!(results_of(gateway, claim).await, Vec::new());
        assert_no_fork(gateway, claim).await;
    }
}

/// The failure codes of the results written for `claim`.
async fn codes_of(gateway: &Gateway, claim: &StoredClaimV1) -> Vec<Option<String>> {
    let results = results_of(gateway, claim).await;
    results
        .into_iter()
        .map(|result| result.failure.map(|failure| failure.code))
        .collect()
}

/// Serve a host with an erasure to repeat, whose worker leaves `claims` alone.
async fn serve_held(host: &Host, claims: &[StoredClaimV1]) -> TestResult {
    let (serving, worker) = host.serve_working().await?;
    assert_eq!(
        serving.status_of("/v1/ledger").await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(settles(&serving.gateway).await);
    tokio::time::sleep(SETTLE).await;
    assert_untouched(&serving.gateway, claims).await;
    worker.stop().await;
    serving.stop().await
}

/// After an older database is put back, the worker reads no claim: none is
/// marked, has a result or has a Fork, across a second restart too. Once the
/// erasure is repeated the worker is woken at once: the erased claim ends with
/// its marker alone, and the claim of another actor is worked.
#[tokio::test]
async fn an_older_database_holds_every_claim_until_the_erasure_is_repeated() -> TestResult {
    let actors = [actor()?.inner(), other_actor()?.inner()];
    let (host, claims) = Host::with_claims(&actors).await?;
    host.put_back_before_an_erasure().await?;
    serve_held(&host, &claims).await?;
    // A second restart while the gate is closed.
    serve_held(&host, &claims).await?;

    let stopped = {
        let (serving, worker) = host.serve_working().await?;
        tokio::time::sleep(SETTLE).await;
        assert_untouched(&serving.gateway, &claims).await;

        let again = serving.erase("private-subject-data").await?;
        serving.receipted(&again).await?;
        // This wait ends long before the longest delay between two passes.
        let marked = until_marked(&serving.gateway, 2).await;
        assert_eq!(marked.len(), 2);
        let markers = markers_of(&serving.gateway).await;
        let erased = TerminalMarkerV1 {
            claim_event_id: claims[0].claim_event_id,
            state: MemberStateV1::Failed,
            code: Some("input-deleted".to_owned()),
        };
        assert_eq!(markers.first(), Some(&erased));
        assert_eq!(codes_of(&serving.gateway, &claims[0]).await, Vec::new());
        // The other claim names no consent of this session.
        let refused = Some("consent-invalid".to_owned());
        assert_eq!(codes_of(&serving.gateway, &claims[1]).await, [refused]);
        for claim in &claims {
            assert_no_fork(&serving.gateway, claim).await;
        }
        worker.stop().await;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// An erasure of a person nobody here can ask for leaves the gate open, so the
/// worker runs: that person's claim ends without a Fork.
#[tokio::test]
async fn a_claim_of_a_person_nobody_here_can_ask_for_ends_without_a_fork() -> TestResult {
    let person = EntityId::from_ulid(Ulid::from_bytes([0x5e; 16]));
    let (host, claims) = Host::with_claims(&[person.inner()]).await?;
    host.put_back_nobody_can_ask(person).await?;

    let stopped = {
        let (serving, worker) = host.serve_working().await?;
        assert_eq!(serving.status_of("/v1/ledger").await?, StatusCode::OK);
        assert_eq!(until_marked(&serving.gateway, 1).await.len(), 1);
        let refused = Some("consent-invalid".to_owned());
        assert_eq!(codes_of(&serving.gateway, &claims[0]).await, [refused]);
        assert_no_fork(&serving.gateway, &claims[0]).await;
        worker.stop().await;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Only the end of the last repeat wakes the counterfactual worker.
#[tokio::test]
async fn only_the_end_of_the_last_repeat_wakes_the_counterfactual_worker() -> TestResult {
    let host = Host::new()?;
    let Serving {
        gateway,
        driver,
        app,
    } = host.serve()?;
    drop(app);
    let keys = keys_of(&gateway)?;
    // The upkeep, which sets the flag itself, is stopped first.
    driver.stop().await;
    let wake = Notify::new();
    let changes = [
        (false, false),
        (true, false),
        (true, false),
        (false, true),
        (false, false),
    ];
    for (repeating, woken) in changes {
        keys.set_repeating(repeating, &wake);
        let permit = tokio::time::timeout(Duration::ZERO, wake.notified()).await;
        assert_eq!(permit.is_ok(), woken, "{repeating}");
    }
    gateway.shutdown().await?;
    Ok(())
}

/// The managed serve starts its worker behind the gate: with an erasure to
/// repeat, the open claim is left alone while both listeners serve.
#[tokio::test]
async fn the_managed_serve_leaves_the_claims_while_an_erasure_has_to_be_repeated() -> TestResult {
    let (host, claims) = Host::with_claims(&[actor()?.inner()]).await?;
    provision_current_peer_for_test(&host.world.fixture.path)?;
    host.put_back_before_an_erasure().await?;
    let (credentials, socket) = host.fork_credentials()?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (gateway, serve) = served_managed_for_test(
        &host.world.fixture.path,
        (
            credentials.as_path(),
            host.world.inputs(&credentials).trust_state,
        ),
        (&socket, Some(host.paths())),
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        async move { drop(stopped.await) },
    )?;
    tokio::pin!(serve);
    let client = async {
        eventually!("the Fork socket was never bound", socket.exists());
        assert_eq!(request(&socket, &bind_payload(5), false)?, rejected(5));
        tokio::time::sleep(SETTLE).await;
        assert_untouched(&gateway, &claims).await;
        TestResult::Ok(())
    };
    tokio::select! {
        served = &mut serve => {
            return Err(format!("the serve ended before the client: {served:?}").into());
        }
        answered = client => answered?
    }
    assert!(stop.send(()).is_ok());
    let served = tokio::time::timeout(Duration::from_secs(30), serve).await?;
    assert!(served.is_ok(), "{served:?}");
    drop(gateway);
    Ok(())
}

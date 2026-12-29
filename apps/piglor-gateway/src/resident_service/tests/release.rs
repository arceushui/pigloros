//! The release launch composition on a host with resident keys: admitted
//! claims whose Forks then meet erasures, older databases and persons nobody
//! can ask for.

use pos_core::{EventReadBounds, SeqRange};
use pos_runtime::PreviewRequestV1;

use super::*;
use crate::counterfactual_service::tests::{markers_of, results_of, settles, until_marked};
use crate::counterfactual_service::{rebuild_counterfactual_state, CounterfactualWorkerTaskV1};
use crate::decision_preview::tests::{on_host, permit, seed, send, Served};
use crate::executor::counterfactual::claim_ports::store::tests::{copy_claim_for, stored_claim_of};
use crate::executor::counterfactual::claim_ports::store::GatewayClaimStoreV1;
use crate::executor::counterfactual::claim_ports::{GatewayClaimRunV1, StoredClaimV1};
use crate::executor::counterfactual::claim_records::ParentCheckV1;
use crate::executor::counterfactual::claim_run::{
    ClaimRunPortsV1 as _, ClaimStorePortsV1 as _, HeldMemberV1,
};
use crate::executor::counterfactual::commit::sources::tests::must;
use crate::executor::counterfactual::member_run::{GuardFailureV1, MemberPortsV1 as _};
use crate::executor::counterfactual::records::{MemberStateV1, TerminalMarkerV1};
use crate::executor::counterfactual::run::{FailureAnswerV1, StepFailureV1};
use crate::executor::decision_preview::tests::{actor as persona, room_of_maker, SOCIETY};
use crate::installed_profiles::tests::{Deployment, Row, LOCAL, VERIFIED_CLOSURE};
use crate::launch_composition::tests::{move_of, provision_body, BODY};
use crate::local_erasure_composition::tests::{erasure_world_provisioned, principal};
use crate::local_principal::{
    local_gateway_over, LocalConsentDraftV1, LocalConsentGrantDraftV1, LocalPrincipalProvisionV1,
};
use crate::simulated_action::{factual_timeline_id, SimulatedActionRequestV1};
use crate::PositiveRegistrationV1;

/// Long enough for a worker that is not held to have run its claims.
const SETTLE: Duration = Duration::from_millis(500);

/// How far a member has run.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Stage {
    Claim,
    Fork,
    FirstTick,
    MidSuffix,
    Complete,
}

/// A host with Local erasure whose persona may Fork and erase, with resident
/// keys still switched off.
fn provisioned() -> TestResult<Host> {
    let person = persona()?;
    let grant = LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: vec!["fork".to_owned(), "ensemble".to_owned()],
        export_permitted: true,
        fork_permitted: true,
    };
    let consent = LocalConsentDraftV1 {
        subject: person,
        grantee: person,
        grants: vec![grant],
    };
    let provision = LocalPrincipalProvisionV1::try_new_provisioned(
        &principal()?,
        [person, actor()?],
        [
            GatewayOperationV1::CREATE_DECISION_PREVIEW,
            GatewayOperationV1::CREATE_TIMELINE,
            GatewayOperationV1::READ_DECISION_PREVIEW,
            GatewayOperationV1::READ_SESSION,
            GatewayOperationV1::REVOKE_CONSENT,
            GatewayOperationV1::SUBMIT_WORLD_ACTION,
            GatewayOperationV1::CREATE_FORK,
            GatewayOperationV1::READ_FORK,
            GatewayOperationV1::CREATE_ENSEMBLE,
            GatewayOperationV1::READ_ENSEMBLE,
            GatewayOperationV1::READ_EVENTS,
            GatewayOperationV1::REQUEST_ERASURE,
            GatewayOperationV1::READ_ERASURE,
        ],
        Some(&consent),
        None,
    )?;
    let world = erasure_world_provisioned(&provision, GatewayModeProfileIdV1::Local)?;
    let host = Host::hosting(world)?;
    provision_body(
        &mut host
            .world
            .host(&ErasureCoordinatorCompositionV1::closed())?,
    )?;
    Ok(host)
}

/// The release launch composition over `host`.
fn release_gateway(
    host: ErasureExecutionHostV1,
    binding: &GatewayModeBindingV1,
    deployment: &Deployment,
) -> TestResult<Gateway> {
    let tuples = deployment.tuples(&Row::ALL);
    let install = |gateway: Gateway| {
        let closure = Some(VERIFIED_CLOSURE);
        gateway.with_table_profiles(&tuples, &deployment.path(), LOCAL, closure)
    };
    let registration = PositiveRegistrationV1::Allowed;
    let gateway = local_gateway_over(host, None, binding, (registration, install))?;
    assert!(gateway.registration_active());
    Ok(gateway.with_composed_for_test())
}

/// The preview of one simulated action of the persona, over a room that
/// `maker` made when one is given. `run` sets its keys apart from those of the
/// persona's other previews.
async fn previewed(gateway: &Gateway, maker: Option<EntityId>, run: &str) -> TestResult<EventId> {
    let app = router(state_of(gateway));
    let (_, session) = send(&app, "GET", "/v1/session", None, None).await?;
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("no consent_ref")?;
    let served = Served {
        gateway: gateway.clone(),
        app,
        consent: EntityId::from_ulid(Ulid::from_string(consent)?),
    };
    let mut request = PreviewRequestV1 {
        profile_id: Row::DeterministicLocal.profile_id().to_owned(),
        ..seed(&served).await?
    };
    if let Some(maker) = maker {
        let consent = served.consent;
        request.scenario_room =
            on_host(gateway, move |host| room_of_maker(host, maker, consent)).await?;
    }
    drop(served);
    let preview_id = {
        let permit = permit(gateway).await?;
        gateway
            .create_decision_preview(permit, &format!("preview{run}"), request)
            .await
            .map_err(|error| format!("{error:?}"))?
            .preview_id
    };
    let action = SimulatedActionRequestV1 {
        preview_id,
        idempotency_key: format!("action{run}"),
        proposal: move_of(persona()?, BODY, 1)?,
        observed_seq: 0,
    };
    gateway
        .submit_simulated_action(action)
        .await
        .map_err(|error| format!("{error:?}"))?;
    Ok(preview_id)
}

/// The claim the public route admits over that preview: a Fork, or an
/// ensemble of an ordinary and an adversarial Fork.
async fn admit(
    gateway: &Gateway,
    ensemble: bool,
    maker: Option<EntityId>,
    run: &str,
) -> TestResult<Ulid> {
    let preview_id = previewed(gateway, maker, run).await?;
    let set = |value_micro: i64| {
        json!([{
            "ordinal": 0,
            "effective_tick": 2,
            "target_entity_id": SOCIETY,
            "field": "signal_a",
            "operation": "set",
            "value_micro": value_micro,
        }])
    };
    let parent = factual_timeline_id(preview_id);
    let mut body = json!({
        "parent_cut": {"timeline_id": parent.inner().to_string(), "seq": 1},
        "horizon_ticks": 3,
        "profile_id": Row::DeterministicLocal.profile_id(),
    });
    let route = if ensemble {
        body["conditions"] = json!([
            {"label": "ordinary", "condition": "ordinary", "interventions": set(250_000)},
            {"label": "adversarial", "condition": "adversarial", "interventions": set(-750_000)},
        ]);
        body["measures"] = json!([]);
        "ensembles"
    } else {
        body["label"] = json!("fork");
        body["interventions"] = set(250_000);
        "forks"
    };
    let app = router(state_of(gateway));
    let uri = format!("/v1/decision-previews/{preview_id}/{route}");
    let key = format!("claim{run}");
    let (status, answer) = send(&app, "POST", &uri, Some(&key), Some(&body)).await?;
    drop(app);
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let claim = answer["request_id"].as_str().ok_or("no request_id")?;
    Ok(Ulid::from_string(claim)?)
}

/// The claim `claim` as the store holds it.
async fn stored(gateway: &Gateway, claim: Ulid) -> TestResult<Arc<StoredClaimV1>> {
    let read = gateway
        .store
        .run_on_host(move |host| stored_claim_of(host, claim))
        .await;
    Ok(Arc::new(
        read.ok().flatten().ok_or("the claim did not read")?,
    ))
}

/// The release ports of `claim`, committing one Tick a suffix step.
async fn ports(gateway: &Gateway, claim: Ulid) -> TestResult<GatewayClaimRunV1<'_>> {
    let claim = stored(gateway, claim).await?;
    let setup = Arc::new(gateway.counterfactual.member_setup(NonZeroU64::MIN));
    Ok(GatewayClaimRunV1::new(
        gateway,
        claim,
        ParentCheckV1::Skip,
        setup,
    ))
}

/// Run member `member` of `claim` up to `stage`, and give its Fork Timeline.
async fn run_to(
    gateway: &Gateway,
    claim: Ulid,
    member: u8,
    stage: Stage,
) -> TestResult<Option<Ulid>> {
    if stage == Stage::Claim {
        return Ok(None);
    }
    let mut claim_ports = ports(gateway, claim).await?;
    let mut steps = claim_ports.member_ports(member);
    drop(claim_ports);
    let child = must(steps.fork_step().await);
    if stage > Stage::Fork {
        let read = must(steps.guarded_read(false).await);
        let declared = must(steps.declare(&read.snapshot).await);
        must(steps.publish(&declared, read.revocation_epoch).await);
        must(steps.admit(&declared, read.revocation_epoch).await);
        let suffixes = match stage {
            Stage::FirstTick => 1,
            Stage::MidSuffix => 2,
            _ => 3,
        };
        for _ in 0..suffixes {
            must(steps.suffix_step().await);
        }
    }
    drop(steps);
    Ok(Some(child))
}

/// Request the persona's erasure and return its receipt.
async fn erase(app: &Router) -> TestResult<Value> {
    let body = erasure_body("private-subject-data");
    let key = Some("erasure-1");
    let (status, receipt) = send(app, "POST", "/v1/me/erasures", key, Some(&body)).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    Ok(receipt)
}

/// Wait for the first receipt of the persona's erasure, so it is frozen.
async fn frozen(app: &Router, receipt: &Value) -> TestResult {
    let id = receipt["request_id"].as_str().ok_or("no request id")?;
    let uri = format!("/v1/me/erasures/{id}");
    eventually!("no first receipt", {
        let (_, erasure) = send(app, "GET", &uri, None, None).await?;
        matches!(
            erasure["state"].as_str(),
            Some("complete" | "partial-failure")
        )
    });
    Ok(())
}

/// The marker of a claim whose person was erased.
fn input_deleted(claim: Ulid) -> TerminalMarkerV1 {
    TerminalMarkerV1 {
        claim_event_id: claim,
        state: MemberStateV1::Failed,
        code: Some("input-deleted".to_owned()),
    }
}

/// A host with resident keys whose database holds one admitted claim of the
/// persona.
struct Released {
    host: Host,
    deployment: Deployment,
    claim: Ulid,
    /// The copy of the claim that names another actor.
    copy: Option<Ulid>,
}

impl Released {
    async fn admitted(ensemble: bool, stranger: Option<EntityId>) -> TestResult<Self> {
        Self::admitted_in(ensemble, stranger, None).await
    }

    /// [`Self::admitted`], over a room that `maker` made when one is given.
    async fn admitted_in(
        ensemble: bool,
        stranger: Option<EntityId>,
        maker: Option<EntityId>,
    ) -> TestResult<Self> {
        let host = provisioned()?;
        let deployment = Deployment::provisioned_with(LOCAL, "full-suffix-from-cut")?;
        pos_runtime::install_test_host_execution_profile_v1(
            Row::LiveLocal.profile_id(),
            LOCAL,
            deployment.bytes(Row::LiveLocal).to_vec(),
        );
        host.command(&["switch-on", &host.world.fixture.path])?;
        let unadmitted = Self {
            host,
            deployment,
            claim: Ulid::nil(),
            copy: None,
        };
        let admitted = {
            let serving = unadmitted.serve_keyed().await?;
            if let Some(maker) = maker {
                serving.person_key(maker).await?;
            }
            let claim = admit(&serving.gateway, ensemble, maker, "").await?;
            let copy = match stranger {
                Some(actor) => {
                    serving.person_key(actor).await?;
                    let actor = actor.inner();
                    let copied = serving
                        .gateway
                        .store
                        .run_on_host(move |host| {
                            let admitted = stored_claim_of(host, claim);
                            copy_claim_for(host, &admitted, actor)
                        })
                        .await;
                    copied.ok().flatten()
                }
                None => None,
            };
            serving.stop().await.map(|()| (claim, copy))
        };
        let (claim, copy) = admitted?;
        Ok(Self {
            claim,
            copy,
            ..unadmitted
        })
    }

    /// The release composition of one serve start, with nothing running yet.
    fn composed(&self) -> TestResult<(Gateway, LocalErasureStartV1, GatewayModeBindingV1)> {
        let place = ResidentPlaceRunnerV1::default();
        self.host.composed_with(place, |host, binding| {
            release_gateway(host, binding, &self.deployment)
        })
    }

    /// Serve without the counterfactual worker, so that a test runs the member
    /// steps itself.
    fn serve(&self) -> TestResult<Serving> {
        let (gateway, started, _) = self.composed()?;
        let driver = LocalErasureDriverTaskV1::spawn_every(&gateway, started, TICK);
        Ok(Serving {
            app: router(state_of(&gateway)),
            gateway,
            driver,
        })
    }

    /// [`Self::serve`], once the persona has a person key.
    async fn serve_keyed(&self) -> TestResult<Serving> {
        let serving = self.serve()?;
        serving.person_key(persona()?).await?;
        Ok(serving)
    }

    /// Serve with the worker, as the serve paths do.
    async fn serve_working(&self) -> TestResult<(Serving, CounterfactualWorkerTaskV1)> {
        let (gateway, started, mode) = self.composed()?;
        // The rebuild, then the driver, then the worker.
        let (rebuilt, driver) = (
            rebuild_counterfactual_state(&gateway, &started, &mode).await?,
            LocalErasureDriverTaskV1::spawn_every(&gateway, started, TICK),
        );
        let worker = rebuilt.spawn(&driver);
        let serving = Serving {
            app: router(state_of(&gateway)),
            gateway,
            driver,
        };
        Ok((serving, worker))
    }

    /// The Events the store holds on the Fork Timeline `fork` itself.
    fn fork_events(&self, fork: Option<Ulid>) -> TestResult<i64> {
        let connection = rusqlite::Connection::open(&self.host.world.fixture.path)?;
        let query = "SELECT COUNT(*) FROM events WHERE timeline_id = ?1";
        let id = fork.map(|fork| fork.to_string()).unwrap_or_default();
        let count = connection.query_row(query, [id], |row| row.get(0));
        drop(connection);
        Ok(count?)
    }

    /// Serve with the worker until the claim ends for the erasure, and check
    /// that the Fork `fork` gained no Event.
    async fn ends_input_deleted(&self, fork: Option<Ulid>, before: i64) -> TestResult {
        let ended = {
            let (serving, worker) = self.serve_working().await?;
            assert_eq!(until_marked(&serving.gateway, 1).await.len(), 1);
            let markers = markers_of(&serving.gateway).await;
            assert_eq!(markers, [input_deleted(self.claim)]);
            assert!(self.fork_events(fork)? <= before);
            worker.stop().await;
            serving.stop().await
        };
        ended?;
        Ok(())
    }
}

/// An older database, taken when the claim's member had run to `stage`, is put
/// back after the persona's erasure. The worker reads no claim and writes
/// nothing until the erasure is repeated; then the claim ends with its marker
/// alone.
async fn older_database_after(stage: Stage) -> TestResult {
    let released = Released::admitted(false, None).await?;
    let claim = released.claim;
    let outcome = {
        let serving = released.serve_keyed().await?;
        let fork = run_to(&serving.gateway, claim, 0, stage).await?;
        serving.stop().await.map(|()| fork)
    };
    let fork = outcome?;
    let backup = released.host.back_up_database()?;
    let erased = {
        let serving = released.serve()?;
        let receipt = erase(&serving.app).await?;
        frozen(&serving.app, &receipt).await?;
        serving.stop().await
    };
    erased?;
    released.host.put_back(&backup)?;
    let before = released.fork_events(fork)?;
    // Only a member past its Fork has written Events of its own.
    assert_eq!(before > 0, stage > Stage::Fork);
    let held = {
        let (serving, worker) = released.serve_working().await?;
        let status = serving.status_of("/v1/ledger").await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(settles(&serving.gateway).await);
        tokio::time::sleep(SETTLE).await;
        assert_eq!(markers_of(&serving.gateway).await, Vec::new());
        let open = stored(&serving.gateway, claim).await?;
        assert_eq!(results_of(&serving.gateway, &open).await, Vec::new());
        assert_eq!(released.fork_events(fork)?, before);

        let again = erase(&serving.app).await?;
        frozen(&serving.app, &again).await?;
        assert_eq!(until_marked(&serving.gateway, 1).await.len(), 1);
        let markers = markers_of(&serving.gateway).await;
        assert_eq!(markers, [input_deleted(claim)]);
        assert!(released.fork_events(fork)? <= before);
        worker.stop().await;
        serving.stop().await
    };
    held?;
    Ok(())
}

#[tokio::test]
async fn an_older_database_with_an_open_claim_writes_nothing() -> TestResult {
    Box::pin(older_database_after(Stage::Claim)).await
}

#[tokio::test]
async fn an_older_database_with_a_fork_writes_nothing() -> TestResult {
    Box::pin(older_database_after(Stage::Fork)).await
}

#[tokio::test]
async fn an_older_database_after_the_first_tick_writes_nothing() -> TestResult {
    Box::pin(older_database_after(Stage::FirstTick)).await
}

#[tokio::test]
async fn an_older_database_in_the_suffix_writes_nothing() -> TestResult {
    Box::pin(older_database_after(Stage::MidSuffix)).await
}

/// An erasure of a person nobody here can ask for leaves the gate open. The
/// persona's claim is worked to a Fork; the same claim naming that person ends
/// without one.
#[tokio::test]
async fn a_person_nobody_here_can_ask_for_gets_no_fork_from_the_release_worker() -> TestResult {
    let person = EntityId::from_ulid(Ulid::from_bytes([0x5e; 16]));
    let released = Released::admitted(false, Some(person)).await?;
    let copy = released.copy.ok_or("the claim was not copied")?;
    released.host.put_back_nobody_can_ask(person).await?;

    let outcome = {
        let (serving, worker) = released.serve_working().await?;
        assert_eq!(serving.status_of("/v1/ledger").await?, StatusCode::OK);
        assert_eq!(until_marked(&serving.gateway, 2).await.len(), 2);

        let held = stored(&serving.gateway, released.claim).await?;
        let results = results_of(&serving.gateway, &held).await;
        let states: Vec<MemberStateV1> = results.iter().map(|result| result.state).collect();
        assert_eq!(states, [MemberStateV1::Complete]);

        let theirs = stored(&serving.gateway, copy).await?;
        let results = results_of(&serving.gateway, &theirs).await;
        let refused: Vec<(Option<&str>, Option<Ulid>)> = results
            .iter()
            .map(|result| {
                let code = result.failure.as_ref().map(|failure| failure.code.as_str());
                (code, result.timeline_id)
            })
            .collect();
        assert_eq!(refused, [(Some("consent-invalid"), None)]);
        let mut ports = GatewayClaimStoreV1::new(&serving.gateway, theirs, ParentCheckV1::Skip);
        let child = ports.held_member(0).await;
        drop(ports);
        assert_eq!(child, Ok(HeldMemberV1::NoChild));
        worker.stop().await;
        serving.stop().await
    };
    outcome?;
    Ok(())
}

/// An erasure frozen after the first member of an ensemble, and after the
/// second member's dry run: neither Fork gains an Event.
#[tokio::test]
async fn an_erasure_between_two_members_leaves_no_further_fork_event() -> TestResult {
    let released = Released::admitted(true, None).await?;
    let claim = released.claim;
    let forks = {
        let serving = released.serve_keyed().await?;
        let first = run_to(&serving.gateway, claim, 0, Stage::Complete).await?;
        let mut claim_ports = ports(&serving.gateway, claim).await?;
        let mut second = claim_ports.member_ports(1);
        drop(claim_ports);
        let child = Some(must(second.fork_step().await));
        let read = must(second.guarded_read(false).await);
        let declared = must(second.declare(&read.snapshot).await);
        let epoch = read.revocation_epoch;
        drop(read);
        let before = [released.fork_events(first)?, released.fork_events(child)?];

        let receipt = erase(&serving.app).await?;
        // The key step waits for the second member, which is told to stop and
        // runs no further step.
        let told = second.stop_flag();
        eventually!("the run was not told to stop", told.load(Ordering::SeqCst));
        let stopped = StepFailureV1::Terminal(FailureAnswerV1::InputDeletedIfErased);
        let refused = second.publish(&declared, epoch).await;
        assert_eq!(refused, Err(GuardFailureV1::Step(stopped)));
        // Past the flag, the frozen Fork is refused all the same.
        told.store(false, Ordering::SeqCst);
        let published = second.publish(&declared, epoch).await;
        assert!(published.is_err());
        let admitted = second.admit(&declared, epoch).await;
        assert!(admitted.is_err());
        assert!(released.fork_events(first)? <= before[0]);
        assert!(released.fork_events(child)? <= before[1]);
        // With the data dropped, the erasure finishes without a restart.
        drop(second);
        frozen(&serving.app, &receipt).await?;
        serving.stop().await.map(|()| (child, before[1]))
    };
    let (child, before) = forks?;
    released.ends_input_deleted(child, before).await?;
    Ok(())
}

/// The claim's room was made by another entity than the persona, which acts.
/// Erasing the maker stops the persona's running Fork.
#[tokio::test]
async fn erasing_the_room_maker_ends_the_running_fork_of_another_entity() -> TestResult {
    let maker = actor()?;
    let released = Released::admitted_in(false, None, Some(maker)).await?;
    let claim = released.claim;
    let ran = {
        let serving = released.serve_keyed().await?;
        serving.person_key(maker).await?;
        let mut claim_ports = ports(&serving.gateway, claim).await?;
        let mut member = claim_ports.member_ports(0);
        drop(claim_ports);
        let child = Some(must(member.fork_step().await));
        let read = must(member.guarded_read(false).await);
        let declared = must(member.declare(&read.snapshot).await);
        let epoch = read.revocation_epoch;
        drop(read);
        let before = released.fork_events(child)?;
        assert!(!member.input_erased().await);

        let receipt = serving.erase("private-subject-data").await?;
        let told = member.stop_flag();
        eventually!("the run was not told to stop", told.load(Ordering::SeqCst));
        let stopped = StepFailureV1::Terminal(FailureAnswerV1::InputDeletedIfErased);
        let refused = member.publish(&declared, epoch).await;
        assert_eq!(refused, Err(GuardFailureV1::Step(stopped)));
        assert!(member.input_erased().await);
        assert!(released.fork_events(child)? <= before);
        drop(member);
        serving.receipted(&receipt).await?;
        serving.stop().await.map(|()| (child, before))
    };
    let (child, before) = ran?;
    // The claim's actor isn't erased: the claim settles, and its member is
    // recorded as failed for the deleted input.
    let settled = {
        let (serving, worker) = released.serve_working().await?;
        assert_eq!(until_marked(&serving.gateway, 1).await.len(), 1);
        let held = stored(&serving.gateway, claim).await?;
        let results = results_of(&serving.gateway, &held).await;
        let ended: Vec<(MemberStateV1, Option<&str>)> = results
            .iter()
            .map(|result| {
                let code = result.failure.as_ref().map(|failure| failure.code.as_str());
                (result.state, code)
            })
            .collect();
        assert_eq!(ended, [(MemberStateV1::Failed, Some("input-deleted"))]);
        assert!(released.fork_events(child)? <= before);
        worker.stop().await;
        serving.stop().await
    };
    settled?;
    Ok(())
}

/// A Fork made after the erasure was asked for and before it froze is frozen
/// with the person's Timelines.
#[tokio::test]
async fn a_fork_made_between_an_erasure_request_and_its_freeze_is_frozen_too() -> TestResult {
    let released = Released::admitted(false, None).await?;
    let claim = released.claim;
    let asked = {
        let Serving {
            gateway,
            driver,
            app,
        } = released.serve_keyed().await?;
        // Nothing freezes the erasure while no driver runs.
        driver.stop().await;
        let receipt = erase(&app).await?;
        let fork = run_to(&gateway, claim, 0, Stage::Fork).await;
        drop(app);
        gateway.shutdown().await?;
        drop(gateway);
        (fork?, receipt)
    };
    let (fork, receipt) = asked;
    let child = TimelineId::from_ulid(fork.ok_or("no Fork")?);
    let covered = {
        let serving = released.serve()?;
        frozen(&serving.app, &receipt).await?;
        let read = serving
            .gateway
            .store
            .run_on_host(move |host| {
                host.read_fenced(|reads| {
                    let bounds = EventReadBounds::new(1_024, 64, 1, usize::MAX);
                    reads.read_bounded(child, SeqRange::all(), bounds)
                })
                .is_err()
            })
            .await;
        assert!(matches!(read, Ok(Some(true))));
        serving.stop().await
    };
    covered?;
    released.ends_input_deleted(fork, 0).await?;
    Ok(())
}

/// Require the answer of an erased resource to a read of `uri`.
async fn reads_deleted(app: &Router, uri: &str, status: StatusCode) -> TestResult {
    let (answered, answer) = send(app, "GET", uri, None, None).await?;
    assert_eq!(answered, status, "{uri}: {answer}");
    assert_eq!(answer["code"], "deleted", "{uri}: {answer}");
    Ok(())
}

/// How the persona's data stops being readable on the host.
#[derive(Clone, Copy)]
enum Gone {
    Erased,
    KeyFileLost,
}

/// The persona's claim is admitted and then their data is gone. The worker ends
/// that claim, its Timeline reads as erased, and a new Fork and a new ensemble
/// run to their end.
async fn works_anew_after(gone: Gone) -> TestResult {
    let released = Released::admitted(false, None).await?;
    let old = released.claim;
    let asked = {
        let serving = released.serve()?;
        let claim = stored(&serving.gateway, old).await?;
        let parent = claim.record.parent_cut.timeline_id;
        if matches!(gone, Gone::Erased) {
            let receipt = erase(&serving.app).await?;
            frozen(&serving.app, &receipt).await?;
        }
        serving.stop().await.map(|()| parent)
    };
    let parent = TimelineId::from_ulid(asked?);
    if matches!(gone, Gone::KeyFileLost) {
        fs::remove_file(released.host.key_file_path())?;
        let database = &released.host.world.fixture.path;
        released
            .host
            .command(&["start-again-without-old-file", database])?;
    }
    let worked = {
        let (serving, worker) = released.serve_working().await?;
        serving.person_key(persona()?).await?;
        assert_eq!(until_marked(&serving.gateway, 1).await.len(), 1);
        assert_eq!(markers_of(&serving.gateway).await, [input_deleted(old)]);
        let events = format!("/v1/timelines/{parent}/events");
        reads_deleted(&serving.app, &events, StatusCode::FORBIDDEN).await?;
        let claim = format!("/v1/forks/{old}");
        reads_deleted(&serving.app, &claim, StatusCode::GONE).await?;

        let fork = admit(&serving.gateway, false, None, "-fork").await?;
        let ensemble = admit(&serving.gateway, true, None, "-ensemble").await?;
        assert_eq!(until_marked(&serving.gateway, 3).await.len(), 3);
        for (claim, members) in [(fork, 1), (ensemble, 2)] {
            let held = stored(&serving.gateway, claim).await?;
            let results = results_of(&serving.gateway, &held).await;
            let states: Vec<MemberStateV1> = results.iter().map(|result| result.state).collect();
            assert_eq!(states, vec![MemberStateV1::Complete; members]);
        }
        worker.stop().await;
        serving.stop().await
    };
    worked?;
    Ok(())
}

#[tokio::test]
async fn a_new_fork_and_ensemble_run_after_an_erasure() -> TestResult {
    Box::pin(works_anew_after(Gone::Erased)).await
}

#[tokio::test]
async fn a_new_fork_and_ensemble_run_after_a_lost_key_file() -> TestResult {
    Box::pin(works_anew_after(Gone::KeyFileLost)).await
}

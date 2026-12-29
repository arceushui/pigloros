//! The society Forks as the counterfactual worker runs them, and the release
//! member inputs under a crash, a new trust policy and a tight graph bound.

use std::sync::atomic::{AtomicUsize, Ordering};

use pos_conformance::TrustPolicySnapshotV1;
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;

use super::*;
use crate::{
    counterfactual_service::{self, tests::until_marked},
    decision_preview::{InstalledEpf1V1, InstalledProfilesV1},
    executor::counterfactual::{
        claim_ports::member::{MemberInputsPortV1, MemberInputsV1},
        claim_records::ClaimRefV1,
    },
    installed_profiles::tests::revoke_digest,
};

/// The state and failure code of each result.
fn ends(results: &[MemberResultV1]) -> Vec<(MemberStateV1, Option<&str>)> {
    results
        .iter()
        .map(|result| {
            let code = result.failure.as_ref().map(|failure| failure.code.as_str());
            (result.state, code)
        })
        .collect()
}

impl Town {
    /// The area values of the complete Fork a public read describes.
    async fn committed(&self, fork: &Value) -> TestResult<Vec<Tick>> {
        assert_eq!(fork["state"], json!("complete"), "{fork}");
        let id = fork["timeline_id"].as_str().ok_or("no timeline_id")?;
        values(&self.emitted_on(Ulid::from_string(id)?).await?)
    }

    /// The claim of an admitted Fork `key` of [`ORDINARY`] over `horizon`
    /// Ticks, on a stopped Gateway.
    async fn stopped_with(self, key: &str, horizon: u64) -> TestResult<(Ulid, Stored)> {
        let claim = self.fork(key, horizon, &ORDINARY).await?;
        let stored = self.stopped().await?;
        Ok((claim, stored))
    }

    /// [`Self::stopped_with`], after the member committed part of its suffix.
    async fn stopped_mid_suffix(self, key: &str) -> TestResult<(Ulid, Stored)> {
        let claim = self.fork(key, 3, &ORDINARY).await?;
        stop_mid_suffix(&self, claim).await?;
        let stored = self.stopped().await?;
        Ok((claim, stored))
    }

    /// The claims of an admitted ensemble and of a Fork stopped mid suffix,
    /// on a stopped Gateway.
    async fn stopped_with_both(self) -> TestResult<(Ulid, Ulid, Stored)> {
        let ensemble = self.ensemble().await?;
        let (resumed, stored) = self.stopped_mid_suffix("resumed").await?;
        Ok((ensemble, resumed, stored))
    }
}

/// [`worked_in`] a town over a `SQLite` store.
async fn worked(mode: Mode) -> TestResult<Vec<Vec<Tick>>> {
    let town = Town::new(mode).await?;
    Box::pin(worked_in(town)).await
}

/// [`worked_in`] a town over a Memory store.
async fn worked_in_memory(mode: Mode) -> TestResult<Vec<Vec<Tick>>> {
    let town = Box::pin(Town::in_memory(mode)).await?;
    Box::pin(worked_in(town)).await
}

/// What the worker committed in `town` for an ordinary Fork, an adversarial
/// one and both members of an ensemble.
async fn worked_in(town: Town) -> TestResult<Vec<Vec<Tick>>> {
    let ordinary = town.fork("ordinary", 3, &ORDINARY).await?;
    let adversarial = town.fork("adversarial", 3, &ADVERSARIAL).await?;
    let ensemble = town.ensemble().await?;
    let started = counterfactual_service::start(&town.gateway, true, Arc::default()).await;
    let worker = must(started);
    assert_eq!(until_marked(&town.gateway, 3).await.len(), 3);
    worker.stop().await;
    let mut committed = Vec::new();
    for claim in [ordinary, adversarial] {
        let fork = town.get(&format!("/v1/forks/{claim}")).await?;
        committed.push(town.committed(&fork).await?);
    }
    let read = town.get(&format!("/v1/ensembles/{ensemble}")).await?;
    for fork in read["forks"].as_array().ok_or("no forks")? {
        committed.push(town.committed(fork).await?);
    }
    town.gateway.shutdown().await?;
    drop(town);
    Ok(committed)
}

#[tokio::test]
async fn the_worker_commits_the_admitted_forks_and_ensembles_in_both_modes() -> TestResult {
    let ordinary = ticks([
        [0.25, 0.0, 0.0],
        [0.25, 0.125, 0.0],
        [0.25, 0.125, 0.093_75],
    ]);
    let adversarial = ticks([
        [-0.75, 0.0, 0.0],
        [-0.75, -0.375, 0.0],
        [-0.75, -0.375, -0.281_25],
    ]);
    let expected = [ordinary.clone(), adversarial.clone(), ordinary, adversarial];
    for mode in [LOCAL_MODE, AIR_GAPPED_MODE] {
        assert_eq!(Box::pin(worked(mode)).await?, expected);
        assert_eq!(Box::pin(worked_in_memory(mode)).await?, expected);
    }
    Ok(())
}

/// Run the first `steps` steps of the claim's member: its Fork, the guarded
/// read, the dry run, the publish and the admission.
async fn crash_after(town: &Town, claim: Ulid, steps: u8) -> TestResult {
    let mut ports = town.ports(claim, 1).await?;
    let mut member = ports.member_ports(0);
    drop(ports);
    must(member.fork_step().await);
    if steps > 1 {
        let read = must(member.guarded_read(false).await);
        if steps > 2 {
            let declared = must(member.declare(&read.snapshot).await);
            if steps > 3 {
                must(member.publish(&declared, read.revocation_epoch).await);
            }
            if steps > 4 {
                must(member.admit(&declared, read.revocation_epoch).await);
            }
        }
    }
    drop(member);
    Ok(())
}

#[tokio::test]
async fn a_fork_resumed_after_any_step_is_the_uninterrupted_one() -> TestResult {
    // Every copy shares the Fork, whose identity the suffix digest covers.
    let (claim, stored) = Town::new(LOCAL_MODE).await?.stopped_after_fork().await?;
    let straight = stored.copied()?.served()?;
    let uninterrupted = straight.complete(claim).await?;
    let expected = straight.emitted(&uninterrupted).await?;
    let uri = format!("/v1/forks/{claim}");
    for steps in 1..=5 {
        let crashed = stored.copied()?.served()?;
        crash_after(&crashed, claim, steps).await?;
        let resumed = crashed.stopped().await?.served()?;
        let result = resumed.complete(claim).await?;
        let digest = result.suffix_digest;
        assert_eq!(digest, uninterrupted.suffix_digest, "{steps}");
        assert_eq!(resumed.emitted(&result).await?, expected, "{steps}");
        let read = resumed.get(&uri).await?;
        assert_eq!(read["replay_claim"], json!("exact"), "{steps}");
        resumed.gateway.shutdown().await?;
        drop(resumed);
    }
    straight.gateway.shutdown().await?;
    drop((straight, stored));
    Ok(())
}

/// A change to the trust policy, given the strict profile's digest.
type Change = fn(&mut TrustPolicySnapshotV1, [u8; 32]);

/// The successor snapshot alone.
fn renewed(_: &mut TrustPolicySnapshotV1, _: [u8; 32]) {}

/// Advances the trust policy before the second member's inputs are read.
struct Successor {
    inner: Arc<dyn MemberInputsPortV1>,
    deployment: Arc<Deployment>,
    change: Change,
}

impl MemberInputsPortV1 for Successor {
    fn member_inputs(&self, claim: ClaimRefV1<'_>, member: u8) -> Option<MemberInputsV1> {
        if member == 1 {
            let digest = self.deployment.digest(Row::DeterministicLocal);
            let change = self.change;
            let advanced = self
                .deployment
                .advance(|successor| change(successor, digest));
            assert!(advanced.is_ok());
        }
        self.inner.member_inputs(claim, member)
    }
}

/// Lowers the release graph bounds, after checking what they are.
struct Tight(Arc<dyn MemberInputsPortV1>);

impl MemberInputsPortV1 for Tight {
    fn member_inputs(&self, claim: ClaimRefV1<'_>, member: u8) -> Option<MemberInputsV1> {
        self.0.member_inputs(claim, member).map(|mut inputs| {
            let bounds = inputs.host.bounds;
            assert_eq!((bounds.max_nodes, bounds.max_edges), (1_000_000, 4_000_000));
            inputs.host.bounds = DependencyGraphBoundsV1 {
                max_nodes: 1,
                max_edges: 1,
            };
            inputs
        })
    }
}

/// The results of the claim's `members`, with the release member inputs as
/// `wrap` answers them.
async fn run_wrapped(
    town: &Town,
    claim: Ulid,
    members: u8,
    wrap: impl FnOnce(Arc<dyn MemberInputsPortV1>) -> Arc<dyn MemberInputsPortV1>,
) -> TestResult<Vec<MemberResultV1>> {
    let budget = NonZeroU64::new(8).ok_or("an empty budget")?;
    let mut setup = town.gateway.counterfactual.member_setup(budget);
    setup.inputs = wrap(Arc::clone(&setup.inputs));
    let stored = town.claim(claim).await?;
    let setup = Arc::new(setup);
    let ports = GatewayClaimRunV1::new(&town.gateway, stored, ParentCheckV1::Skip, setup);
    run_members(ports, claim, members).await
}

#[tokio::test]
async fn a_new_trust_policy_between_members_ends_the_later_one() -> TestResult {
    let changes: [Change; 2] = [renewed, revoke_digest];
    for change in changes {
        let town = Town::new(LOCAL_MODE).await?;
        let claim = town.ensemble().await?;
        let deployment = Arc::clone(&town.deployment);
        let results = run_wrapped(&town, claim, 2, |inner| {
            Arc::new(Successor {
                inner,
                deployment,
                change,
            })
        })
        .await?;
        assert_eq!(
            ends(&results),
            [
                (MemberStateV1::Complete, None),
                (MemberStateV1::Failed, Some("incompatible-profile")),
            ]
        );
        town.gateway.shutdown().await?;
        drop(town);
    }
    Ok(())
}

#[tokio::test]
async fn a_new_trust_policy_leaves_a_committed_member_incomplete_after_a_restart() -> TestResult {
    let (claim, stored) = Town::new(LOCAL_MODE)
        .await?
        .stopped_mid_suffix("committed")
        .await?;
    stored.deployment.advance(|_| {})?;
    let town = stored.served()?;
    let results = run_members(town.ports(claim, 8).await?, claim, 1).await?;
    assert_eq!(
        ends(&results),
        [(MemberStateV1::Incomplete, Some("incompatible-profile"))]
    );
    town.gateway.shutdown().await?;
    drop(town);
    Ok(())
}

#[tokio::test]
async fn a_graph_over_the_bounds_ends_the_member_incomplete() -> TestResult {
    let town = Town::new(LOCAL_MODE).await?;
    let claim = town.fork("over", 3, &ORDINARY).await?;
    let results = run_wrapped(&town, claim, 1, |inner| Arc::new(Tight(inner))).await?;
    assert_eq!(
        ends(&results),
        [(MemberStateV1::Failed, Some("counterfactual-incomplete"))]
    );
    assert_eq!(results[0].fork_generation, None);
    town.gateway.shutdown().await?;
    drop(town);
    Ok(())
}

/// The installed profiles, counting each read of the trust policy.
struct Counted {
    inner: Arc<dyn InstalledProfilesV1>,
    reads: Arc<AtomicUsize>,
}

impl InstalledProfilesV1 for Counted {
    fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.installed_epf1(profile_id)
    }
}

/// The store served with its installed profiles counted in `reads`.
fn served_counting(stored: Stored, reads: &Arc<AtomicUsize>) -> TestResult<Town> {
    let reads = Arc::clone(reads);
    let count = |gateway: Gateway| match gateway.decision_previews.installed.clone() {
        Some(inner) => gateway.with_installed_profiles_for_test(Arc::new(Counted { inner, reads })),
        None => gateway,
    };
    stored.served_with((PositiveRegistrationV1::Allowed, count))
}

#[tokio::test]
async fn each_opened_member_reads_the_trust_policy_once() -> TestResult {
    let (ensemble, resumed, stored) = Town::new(LOCAL_MODE).await?.stopped_with_both().await?;
    let reads = Arc::new(AtomicUsize::new(0));
    let town = served_counting(stored, &reads)?;

    for (claim, members) in [(ensemble, 2), (resumed, 1)] {
        let before = reads.load(Ordering::SeqCst);
        let results = run_members(town.ports(claim, 8).await?, claim, members).await?;
        let complete = vec![(MemberStateV1::Complete, None); usize::from(members)];
        assert_eq!(ends(&results), complete);
        let read = reads.load(Ordering::SeqCst) - before;
        assert_eq!(read, usize::from(members));
    }
    town.gateway.shutdown().await?;
    drop(town);
    Ok(())
}

#[tokio::test]
async fn without_a_registered_profile_forks_are_refused_and_an_open_claim_ends() -> TestResult {
    let (claim, stored) = Town::new(LOCAL_MODE).await?.stopped_with("open", 1).await?;
    let town = stored.served_with((PositiveRegistrationV1::Refused, |gateway| gateway))?;
    let (status, answer) = town.post_fork("refused", 1, &ORDINARY, SOCIETY).await?;
    assert_eq!(
        (status, answer["code"].clone()),
        (StatusCode::CONFLICT, json!("incompatible-profile"))
    );
    let results = run_members(town.ports(claim, 8).await?, claim, 1).await?;
    assert_eq!(
        ends(&results),
        [(MemberStateV1::Failed, Some("incompatible-profile"))]
    );
    assert_eq!(results[0].timeline_id, None);
    town.gateway.shutdown().await?;
    drop(town);
    Ok(())
}

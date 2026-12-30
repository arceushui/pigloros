//! The store commands of a society Fork's run over `SQLite`, with other
//! requests between them.
//!
//! With `PIGLOROS_MEASURE_LARGEST` set, the Fork is the largest launch one,
//! 1,280 Ticks under 1,024 assignments to area A, and the times of its
//! commands are printed and held to their limits. Otherwise the Fork is short,
//! and only what the commands do is checked.

use std::{
    io::Write as _,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use pos_core::{ErasureContainmentGateV1, EventStore as _, TimelineId};
use pos_store::sqlite::SqliteStore;
use pos_time::counterfactual::dependency_graph::{
    DependencyGraphBoundsV1, MAX_DEPENDENCY_GRAPH_EDGES_V1, MAX_DEPENDENCY_GRAPH_NODES_V1,
};

use super::lab::{fork_timeline, lab, stored_claim, LabV1, PlanV1, TestResult};
use crate::{
    counterfactual_service::SUFFIX_TICK_BUDGET,
    executor::counterfactual::{
        claim_ports::GatewayClaimRunV1,
        claim_records::ParentCheckV1,
        claim_run::ClaimRunPortsV1 as _,
        commit::sources::tests::must,
        member_run::{MemberPortsV1 as _, RecordedGraphCheckV1, SuffixOutcomeV1},
    },
    Gateway, MAX_TIMELINES,
};

/// Set to run the largest Fork and hold its commands to their limits.
const MEASURE: &str = "PIGLOROS_MEASURE_LARGEST";
/// The longest the store worker may be held by one command.
const HELD: Duration = Duration::from_millis(500);
/// The longest one command of the final check may take.
const CHECK_COMMAND: Duration = Duration::from_millis(50);
/// The longest the whole final check may take.
const WHOLE_CHECK: Duration = Duration::from_secs(10);
/// The rows one command of the payload check reads, as the erasure does.
const PAGE_ROWS: usize = 8_192;
/// The stored bytes one command of the payload check reads.
const PAGE_BYTES: usize = 8 * 1024 * 1024;

/// The Fork one run makes.
#[derive(Clone, Copy)]
struct SizeV1 {
    ticks: u16,
    /// The assignments to area A.
    assignments: u16,
    /// The rows one command of the final check reads, when fewer than served.
    graph_rows: Option<usize>,
}

/// The largest launch Fork, which is measured.
const LARGEST: SizeV1 = SizeV1 {
    ticks: 1_280,
    assignments: 1_024,
    graph_rows: None,
};
/// Two full suffix steps and more, with a final check of several commands.
const SHORT: SizeV1 = SizeV1 {
    ticks: 40,
    assignments: 4,
    graph_rows: Some(64),
};

/// When each of the other requests was answered, and how long it waited.
type AnswersV1 = Arc<Mutex<Vec<(Instant, Duration)>>>;

/// The times of the calls of one member's run, each under its name.
#[derive(Default)]
struct TimesV1(Vec<(&'static str, Instant, Duration)>);

impl TimesV1 {
    async fn timed<T>(
        &mut self,
        name: &'static str,
        call: impl std::future::Future<Output = T>,
    ) -> T {
        let started = Instant::now();
        let value = call.await;
        self.0.push((name, started, started.elapsed()));
        value
    }

    /// The times of the calls named `name`.
    fn of(&self, name: &'static str) -> impl Iterator<Item = Duration> + '_ {
        let named = self.0.iter().filter(move |call| call.0 == name);
        named.map(|call| call.2)
    }

    fn longest(&self, name: &'static str) -> Duration {
        self.of(name).max().unwrap_or_default()
    }

    /// How many of `answers` came while a call named `name` ran.
    fn answered_during(&self, name: &'static str, answers: &[(Instant, Duration)]) -> usize {
        let during = |at: &Instant| {
            let mut named = self.0.iter().filter(|call| call.0 == name);
            named.any(|(_, started, took)| *started <= *at && *at <= *started + *took)
        };
        answers.iter().filter(|(at, _)| during(at)).count()
    }
}

/// Ask the store for its root count over and over, as other requests would.
fn asking(gateway: &Gateway) -> (AnswersV1, tokio::task::JoinHandle<()>) {
    let answers = AnswersV1::default();
    let (gateway, kept) = (gateway.clone(), Arc::clone(&answers));
    let asked = tokio::spawn(async move {
        loop {
            let started = Instant::now();
            if gateway.store.root_count(MAX_TIMELINES).await.is_ok() {
                let answer = (Instant::now(), started.elapsed());
                kept.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(answer);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    (answers, asked)
}

/// Run the ordinary member of the lab's claim to its checked graph, one store
/// command at a time.
async fn run_member(lab: &LabV1, size: SizeV1) -> TestResult<TimesV1> {
    let claim = Arc::new(stored_claim(&lab.gateway, lab.ensemble_id).await?);
    let bounds = DependencyGraphBoundsV1 {
        max_nodes: MAX_DEPENDENCY_GRAPH_NODES_V1,
        max_edges: MAX_DEPENDENCY_GRAPH_EDGES_V1,
    };
    let setup = lab.setup(1, SUFFIX_TICK_BUDGET, bounds);
    let mut ports = GatewayClaimRunV1::new(&lab.gateway, claim, ParentCheckV1::Skip, setup);
    let mut member = ports.member_ports(0);
    drop(ports);
    let mut times = TimesV1::default();
    must(times.timed("fork", member.fork_step()).await);
    let read = must(times.timed("read", member.guarded_read(false)).await);
    let declared = must(times.timed("declare", member.declare(&read.snapshot)).await);
    let epoch = read.revocation_epoch;
    drop(read);
    must(
        times
            .timed("publish", member.publish(&declared, epoch))
            .await,
    );
    must(times.timed("admit", member.admit(&declared, epoch)).await);
    loop {
        match must(times.timed("suffix", member.suffix_step()).await) {
            SuffixOutcomeV1::Paused { .. } => {}
            SuffixOutcomeV1::Completed(_) => break,
            other @ SuffixOutcomeV1::Failed { .. } => return Err(format!("{other:?}").into()),
        }
    }
    if let Some(rows) = size.graph_rows {
        member.read_graph_in(rows);
    }
    while must(times.timed("check", member.verify_recorded_graph()).await)
        == RecordedGraphCheckV1::Unfinished
    {}
    drop(member);
    Ok(times)
}

/// The time of each command of the payload check of `fork`, which reads its
/// stored rows a page at a time.
fn payload_pages(path: &str, fork: TimelineId) -> TestResult<Vec<Duration>> {
    let mut store = SqliteStore::open(path)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let mut after = None;
    let mut pages = Vec::new();
    loop {
        let started = Instant::now();
        let page = store.stored_rows_page(fork, after.as_deref(), PAGE_ROWS, PAGE_BYTES)?;
        pages.push(started.elapsed());
        assert!(!page.clear);
        after = page.next;
        if after.is_none() {
            return Ok(pages);
        }
    }
}

#[tokio::test]
async fn a_fork_runs_and_is_checked_in_commands_that_let_others_in() -> TestResult {
    let measured = std::env::var_os(MEASURE).is_some();
    let size = if measured { LARGEST } else { SHORT };
    let lab = lab(PlanV1 {
        run: None,
        horizon: size.ticks,
        assignments: size.assignments,
        ..PlanV1::default()
    })
    .await?;
    let (answers, asked) = asking(&lab.gateway);
    let run_started = Instant::now();
    let times = run_member(&lab, size).await;
    let ran = run_started.elapsed();
    asked.abort();
    let times = times?;
    let answers = answers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let pages = payload_pages(&lab.path()?, fork_timeline(&lab, 0)?)?;
    drop(lab);

    // Another request is served between two commands of the final check.
    let checks = times.of("check").count();
    assert!(checks > 1, "{checks}");
    assert!(times.answered_during("check", &answers) > 0);

    let longest_wait = answers.iter().map(|answer| answer.1).max();
    let whole_check: Duration = times.of("check").sum();
    let longest_page = pages.iter().copied().max();
    let mut printed = std::io::stderr();
    writeln!(
        printed,
        "the run took {ran:?}, with {} other answers",
        answers.len()
    )?;
    for name in [
        "fork", "read", "declare", "publish", "admit", "suffix", "check",
    ] {
        writeln!(
            printed,
            "{name}: {} calls, longest {:?}, together {:?}",
            times.of(name).count(),
            times.longest(name),
            times.of(name).sum::<Duration>(),
        )?;
    }
    let slow: Vec<(usize, Duration)> = times
        .of("check")
        .enumerate()
        .filter(|(_, took)| *took > CHECK_COMMAND)
        .collect();
    writeln!(
        printed,
        "{} of {checks} check calls took over {CHECK_COMMAND:?}, the first: {:?}",
        slow.len(),
        &slow[..slow.len().min(20)],
    )?;
    let slowest = slow.iter().max_by_key(|call| call.1);
    writeln!(printed, "the slowest check call, by position: {slowest:?}")?;
    writeln!(printed, "another request waited at most {longest_wait:?}")?;
    writeln!(
        printed,
        "payload check: {} commands, longest {longest_page:?}",
        pages.len()
    )?;
    if measured {
        assert!(longest_wait <= Some(HELD));
        assert!(longest_page <= Some(HELD));
        assert!(times.longest("suffix") <= HELD);
        assert!(times.longest("check") <= CHECK_COMMAND);
        assert!(whole_check <= WHOLE_CHECK);
    }
    Ok(())
}

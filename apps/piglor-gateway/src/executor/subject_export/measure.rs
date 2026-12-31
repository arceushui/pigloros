//! Throwaway measurement of the stepped Subject Export; this branch is never
//! merged. One process measures one case, named by `M_CASE`. Every result line
//! is `M|case|metric|median|min|max|runs`.

use std::{
    io::Write as _,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError,
    },
    time::{Duration, Instant},
};

use pos_conformance::draft_execution_profile_bytes_v1;
use pos_core::{
    subject_exports_timeline, CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1, EntityId,
    EventDraft, GatewayRevisionKindV1, Kind, TimelineId,
};
use pos_plugin_world::{SensorKindV1, WorldObservationV1, EVENT_TYPE_OBSERVATION_V1};
use pos_runtime::{
    decode_export_replay_records_v1, export_claim_entity_v1, subject_export_claim_key_v1,
    ErasureExecutionHostV1, ExportReplayReleaseV1, SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
};
use pos_store::{
    measure_probe::{CIPHER_CALLS, CIPHER_NANOS},
    person_seal_test_support::TestPersonKeyServiceV1,
};

use super::tests::{
    append_export_event, export_admission_of, fresh_export_commit, member_bytes_of, owned_root,
    read_export_page, sqlite_export_host, stored_revision, MustV1, EVENTS, PRINCIPAL,
    REVISIONS_ONLY,
};
use super::*;
use crate::executor::StoreExecutor;

const RUNS: usize = 5;
const APPEND: usize = 8_192;

/// Name, worker time and cipher time of each timed command.
pub(crate) static LOG: Mutex<Vec<(&'static str, u64, u64)>> = Mutex::new(Vec::new());

/// Logs the time from its creation to its drop under `name`.
pub(crate) struct Timer {
    name: &'static str,
    started: Instant,
    cipher: u64,
}

impl Timer {
    pub(crate) fn new(name: &'static str) -> Self {
        Self {
            name,
            started: Instant::now(),
            cipher: CIPHER_NANOS.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let nanos = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let cipher = CIPHER_NANOS
            .load(Ordering::Relaxed)
            .saturating_sub(self.cipher);
        LOG.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((self.name, nanos, cipher));
    }
}

fn say(line: &str) {
    writeln!(std::io::stderr().lock(), "{line}").must();
}

#[allow(clippy::cast_precision_loss)]
fn millis(nanos: u64) -> f64 {
    nanos as f64 / 1_000_000.0
}

fn status_mib(field: &str) -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.trim_start_matches(':').split_whitespace().next())
        .and_then(|kib| kib.parse::<u32>().ok())
        .unwrap_or(0);
    f64::from(kib) / 1024.0
}

/// Set the peak resident size back to the present one.
fn reset_peak() {
    drop(std::fs::write("/proc/self/clear_refs", "5"));
}

/// The values of each metric over the runs.
#[derive(Default)]
struct Series(Vec<(String, Vec<f64>)>);

impl Series {
    fn add(&mut self, part: &str, value: f64) {
        match self.0.iter_mut().find(|(name, _)| name == part) {
            Some((_, values)) => values.push(value),
            None => self.0.push((part.to_owned(), vec![value])),
        }
    }

    fn print(&mut self, case: &str) {
        for (part, values) in &mut self.0 {
            values.sort_by(f64::total_cmp);
            let count = values.len();
            say(&format!(
                "M|{case}|{part}|{:.2}|{:.2}|{:.2}|{count}",
                values[count / 2],
                values[0],
                values[count - 1],
            ));
        }
    }
}

/// Add the longest, the last and the number of the commands of each name.
fn add_log(series: &mut Series, prefix: &str) {
    let log = std::mem::take(&mut *LOG.lock().unwrap_or_else(PoisonError::into_inner));
    for name in ["pin", "build", "plan", "fold", "ending", "final"] {
        let times: Vec<u64> = log
            .iter()
            .filter(|entry| entry.0 == name)
            .map(|entry| entry.1)
            .collect();
        let Some(&last) = times.last() else { continue };
        let longest = times.iter().copied().max().unwrap_or(0);
        series.add(&format!("{prefix}{name}_longest_ms"), millis(longest));
        if name == "build" || name == "fold" {
            series.add(&format!("{prefix}{name}_last_ms"), millis(last));
            series.add(
                &format!("{prefix}{name}_commands"),
                f64::from(u32::try_from(times.len()).unwrap_or(u32::MAX)),
            );
        }
        let cipher = log
            .iter()
            .filter(|entry| entry.0 == name)
            .map(|entry| entry.2)
            .max()
            .unwrap_or(0);
        if cipher > 0 {
            series.add(&format!("{prefix}{name}_cipher_max_ms"), millis(cipher));
        }
    }
    let cipher: u64 = log.iter().map(|entry| entry.2).sum();
    series.add(&format!("{prefix}cipher_total_ms"), millis(cipher));
}

/// Ask for a trivial read again and again until `stop`; the longest wait.
async fn probe(executor: StoreExecutor, stop: Arc<AtomicBool>) -> Duration {
    let mut worst = Duration::ZERO;
    while !stop.load(Ordering::SeqCst) {
        let started = Instant::now();
        drop(executor.run_read_step(|_| ()).await);
        worst = worst.max(started.elapsed());
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    worst
}

struct Bench {
    case: String,
    include: ExportIncludeV1,
    executor: StoreExecutor,
    actor: EntityId,
    _directory: tempfile::TempDir,
}

/// A keyed actor on a SQLite host.
fn keyed_host() -> (ErasureExecutionHostV1, EntityId, tempfile::TempDir) {
    let directory = tempfile::tempdir().must();
    let mut host = sqlite_export_host(&directory);
    host.serve_person_keys(Some(Arc::new(TestPersonKeyServiceV1)))
        .must();
    let actor = EntityId::new();
    host.assign_test_person_key(actor).must();
    (host, actor, directory)
}

/// `count` copies of `draft` on new roots of the actor, `per` to each.
fn seed(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    draft: &EventDraft,
    count: usize,
    per: usize,
) -> Vec<TimelineId> {
    let mut made = Vec::new();
    let mut left = count;
    while left > 0 {
        let timeline = owned_root(host, actor, 0);
        let mut here = per.min(left);
        left -= here;
        let chunk = if draft.payload.as_slice().len() > 1_024 {
            8
        } else {
            APPEND
        };
        while here > 0 {
            let drafts = vec![draft.clone(); here.min(chunk)];
            here -= drafts.len();
            host.command_sender()
                .must()
                .append(timeline, &drafts)
                .must();
        }
        made.push(timeline);
    }
    made
}

fn served_limits(replay_lifted: bool) -> ExportLimitsV1 {
    let limits = ExportLimitsV1 {
        per_minute: u32::MAX,
        exports: 100_000,
        ..ExportLimitsV1::SERVED
    };
    if replay_lifted {
        ExportLimitsV1 {
            replay_time: Duration::from_secs(3_600),
            build_budget: Duration::from_secs(3_600),
            ..limits
        }
    } else {
        limits
    }
}

fn admission(limits: ExportLimitsV1) -> ExportAdmissionV1 {
    ExportAdmissionV1 {
        release: Some(ExportReplayReleaseV1 {
            epf1: draft_execution_profile_bytes_v1("replay-v1").must(),
            tps1: b"trust-policy".to_vec(),
            continuity: None,
            evaluator_digest: [7; 32],
        }),
        ..export_admission_of(limits)
    }
}

impl Bench {
    /// One `createExport`, as the route runs it.
    async fn create(&self, key: &str, limits: ExportLimitsV1) -> ExportResult<EventId> {
        let commit = fresh_export_commit(self.actor, key, self.include);
        let admission = Arc::new(admission(limits));
        let (pinning, committed) = (Arc::clone(&admission), commit);
        let pinned = self
            .executor
            .subject_export_command(move |host| {
                pin_new_export(host, &committed, &pinning, Instant::now())
            })
            .await
            .must()?;
        let ExportPinV1::Build(new) = pinned else {
            return Err(SubjectExportFailureV1::Internal);
        };
        let new = Box::pin(self.executor.build_new_export(*new, &|| true))
            .await?
            .ok_or(SubjectExportFailureV1::Internal)?;
        self.executor
            .subject_export_command(move |host| {
                finish_new_export(host, &commit, &admission, new, Instant::now())
                    .map(|admitted| admitted.export_id)
            })
            .await
            .must()
    }

    /// One `getExport` page of `export_id`, as the route runs it.
    async fn page(&self, export_id: EventId) -> ExportResult<()> {
        let read = ExportPageReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor: self.actor,
            cursor: None,
        };
        let (stored, build) = self
            .executor
            .subject_export_command(move |host| {
                let _timer = Timer::new("pin");
                pin_export_page(host, &read, &served_limits(false), Instant::now())
            })
            .await
            .must()?;
        let build = Box::pin(self.executor.run_export_build(build, &|| true))
            .await?
            .ok_or(SubjectExportFailureV1::Internal)?;
        self.executor
            .subject_export_command(move |host| {
                let _timer = Timer::new("final");
                finish_export_page(host, &read, &stored, build).map(drop)
            })
            .await
            .must()
    }

    /// The results and skipped Timelines the records of `export_id` name.
    async fn records(&self, export_id: EventId) -> (usize, usize) {
        let actor = self.actor;
        self.executor
            .subject_export_command(move |host| {
                let page = read_export_page(host, actor, export_id, None)?;
                let bytes = member_bytes_of(host, actor, export_id, page.member_count - 1)?;
                Ok(decode_export_replay_records_v1(&bytes)
                    .map(|records| (records.entries.len(), records.skipped.len()))
                    .unwrap_or((0, usize::MAX)))
            })
            .await
            .must()
            .unwrap_or((usize::MAX, usize::MAX))
    }

    /// Five creations and page reads, and the medians of their metrics.
    async fn measure(&self, variant: &str, replay_lifted: bool) {
        let case = format!("{}-{variant}", self.case);
        let limits = served_limits(replay_lifted);
        let mut series = Series::default();
        let mut last = None;
        for run in 0..RUNS {
            LOG.lock().unwrap_or_else(PoisonError::into_inner).clear();
            CIPHER_CALLS.store(0, Ordering::Relaxed);
            reset_peak();
            series.add("rss_before_mib", status_mib("VmRSS"));
            let stop = Arc::new(AtomicBool::new(false));
            let probing = tokio::spawn(probe(self.executor.clone(), Arc::clone(&stop)));
            let started = Instant::now();
            let created = self.create(&format!("{case}-{run}"), limits).await;
            let total = started.elapsed();
            stop.store(true, Ordering::SeqCst);
            let wait = probing.await.must();
            series.add("total_ms", total.as_secs_f64() * 1_000.0);
            series.add("other_command_wait_ms", wait.as_secs_f64() * 1_000.0);
            series.add("rss_peak_mib", status_mib("VmHWM"));
            let calls = CIPHER_CALLS.load(Ordering::Relaxed);
            series.add("cipher_calls", calls.to_string().parse().unwrap_or(0.0));
            add_log(&mut series, "");
            match created {
                Ok(export_id) => last = Some(export_id),
                Err(error) => {
                    say(&format!("M|{case}|FAILED|create|{error:?}"));
                    break;
                }
            }
        }
        series.print(&case);
        let Some(export_id) = last else { return };
        let (entries, skipped) = self.records(export_id).await;
        say(&format!(
            "M|{case}|records|results={entries} skipped={skipped}"
        ));
        let mut reads = Series::default();
        for _ in 0..RUNS {
            LOG.lock().unwrap_or_else(PoisonError::into_inner).clear();
            reset_peak();
            let stop = Arc::new(AtomicBool::new(false));
            let probing = tokio::spawn(probe(self.executor.clone(), Arc::clone(&stop)));
            let started = Instant::now();
            let read = self.page(export_id).await;
            let total = started.elapsed();
            stop.store(true, Ordering::SeqCst);
            let wait = probing.await.must();
            reads.add("page_total_ms", total.as_secs_f64() * 1_000.0);
            reads.add("page_other_command_wait_ms", wait.as_secs_f64() * 1_000.0);
            reads.add("page_rss_peak_mib", status_mib("VmHWM"));
            add_log(&mut reads, "page_");
            if let Err(error) = read {
                say(&format!("M|{case}|FAILED|page|{error:?}"));
                break;
            }
        }
        reads.print(&case);
    }

    /// Fill the `exports` Timeline to 1,023 claims with copies of one.
    async fn fill_claims(&self) {
        let actor = self.actor;
        let held = self
            .executor
            .subject_export_command(move |host| {
                let events = scan_subject_exports(host)?.events;
                let present = events.len();
                let payload = events
                    .first()
                    .map(|event| event.payload.as_slice().to_vec())
                    .ok_or(SubjectExportFailureV1::Internal)?;
                for index in present..1_023 {
                    let entity = export_claim_entity_v1(&subject_export_claim_key_v1(
                        PRINCIPAL,
                        actor,
                        &format!("copy-{index}"),
                    ));
                    drop(append_export_event(
                        host,
                        subject_exports_timeline(),
                        entity,
                        SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
                        payload.clone(),
                    ));
                }
                Ok((scan_subject_exports(host)?.events.len(), payload.len()))
            })
            .await
            .must()
            .must();
        say(&format!(
            "M|{}|claims|held={} claim_bytes={}",
            self.case, held.0, held.1
        ));
    }
}

fn bench(case: &str, fill: impl FnOnce(&mut ErasureExecutionHostV1, EntityId)) -> Bench {
    let (mut host, actor, directory) = keyed_host();
    let seeding = Instant::now();
    fill(&mut host, actor);
    say(&format!(
        "M|{case}|seed|seconds={:.1}",
        seeding.elapsed().as_secs_f64()
    ));
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let permit = authority.serving_append_permit().must();
    Bench {
        case: case.to_owned(),
        include: if case == "rev1023" {
            REVISIONS_ONLY
        } else {
            EVENTS
        },
        executor: StoreExecutor::new_with_harness_host(host, permit).must(),
        actor,
        _directory: directory,
    }
}

fn note(entity: EntityId, payload: usize) -> EventDraft {
    EventDraft::new(
        entity,
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(vec![7; payload]),
    )
}

fn observation(actor: EntityId) -> EventDraft {
    let payload = WorldObservationV1 {
        body_entity_id: actor,
        tick: 1,
        step_index: 0,
        pos_x: 1.0,
        pos_y: 2.0,
        pos_z: 3.0,
        orient_w: 1.0,
        orient_x: 0.0,
        orient_y: 0.0,
        orient_z: 0.0,
        vel_lin_x: 0.0,
        vel_lin_y: 0.0,
        vel_lin_z: 0.0,
        vel_ang_x: 0.0,
        vel_ang_y: 0.0,
        vel_ang_z: 0.0,
        sensor_kind: SensorKindV1::Proximity.as_u8(),
        sensor_value: vec![0; 4],
    }
    .encode()
    .must();
    EventDraft::new(actor, Kind::new(EVENT_TYPE_OBSERVATION_V1), payload)
}

/// The Events, Events per Timeline and payload of one notes case, and whether
/// the rows are the actor's own.
fn notes_case(case: &str) -> Option<(bool, usize, usize, usize)> {
    match case {
        "w131072" => Some((false, 131_072, 8_192, 1)),
        "k131072" => Some((true, 131_072, 8_192, 1)),
        "w226719" => Some((false, 226_719, 8_192, 1)),
        "k184320" => Some((true, 184_320, 8_192, 1)),
        "w131072one" => Some((false, 131_072, 131_072, 1)),
        "w226719one" => Some((false, 226_719, 226_719, 1)),
        "large" => Some((true, 62, 31, 262_000)),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement, run by its own workflow"]
async fn measure_2035() {
    let processor = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|line| line.split_once(':'))
        .map_or_else(|| "unknown".to_owned(), |(_, name)| name.trim().to_owned());
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get);
    say(&format!(
        "M|processor|{processor}, {cpus} logical processors"
    ));
    let case = std::env::var("M_CASE").unwrap_or_default();
    if let Some((kept, count, per, payload)) = notes_case(&case) {
        let bench = bench(&case, |host, actor| {
            let entity = if kept { actor } else { EntityId::new() };
            drop(seed(host, actor, &note(entity, payload), count, per));
        });
        bench.measure("served", false).await;
        bench.measure("fold-lifted", true).await;
        // One more 256 Events shows how near the byte limits the cut is.
        let actor = bench.actor;
        let entity = if kept { actor } else { EntityId::new() };
        let extra = note(entity, payload);
        bench
            .executor
            .subject_export_command(move |host| {
                drop(seed(host, actor, &extra, 256, 256));
                Ok(())
            })
            .await
            .must()
            .must();
        let over = bench.create("over", served_limits(true)).await;
        say(&format!(
            "M|{case}|with_256_more|{}",
            over.map_or_else(|error| format!("{error:?}"), |_| "admitted".to_owned())
        ));
    } else if case == "obs" {
        let bench = bench(&case, |host, actor| {
            drop(seed(host, actor, &observation(actor), 32_768, 16_384));
        });
        bench.measure("served", false).await;
        bench.measure("fold-lifted", true).await;
    } else if case == "empty1023" {
        let bench = bench(&case, |host, actor| {
            for _ in 0..1_023 {
                owned_root(host, actor, 0);
            }
        });
        bench.measure("served", false).await;
        bench.fill_claims().await;
        bench.measure("claims-full", false).await;
    } else if case == "rev1023" {
        let bench = bench(&case, |host, actor| {
            for _ in 0..1_023 {
                stored_revision(host, GatewayRevisionKindV1::Preference, actor);
            }
        });
        bench.measure("served", false).await;
    } else {
        say(&format!("M|unknown case {case}"));
    }
}

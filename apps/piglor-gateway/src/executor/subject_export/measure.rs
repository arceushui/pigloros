//! Throwaway measurement for the stepped Subject Export; this branch is never
//! merged. One process measures one case, named by `M_*` variables. Every
//! result line is `M|case|operation|part|median|min|max|runs`.

use std::{
    collections::BTreeSet,
    io::Write as _,
    sync::{atomic::AtomicU64, atomic::Ordering, Arc},
    time::{Duration, Instant},
};

use pos_conformance::{
    draft_execution_profile_bytes_v1, export_timeline_result_v1, EXPORT_FOLD_FINAL_NANOS,
    EXPORT_FOLD_LOOP_NANOS,
};
use pos_core::{
    EntityId, PersonColumnV1, PersonEventHeaderV1, PersonKeyRefV1, PersonRecordRefV1,
    PersonRecordSaltV1, PersonSealErrorV1, PersonSealPortV1, PersonSealSessionV1,
    PersonTickReaderV1, PersonTickRefV1, PersonTickWriterV1, ResidentKeyRowV1,
};
use pos_plugin_world::{SensorKindV1, WorldObservationV1, EVENT_TYPE_OBSERVATION_V1};
use pos_store::{
    measure_probe::{
        CIPHER_CALLS, CIPHER_NANOS, LEND_NANOS,
    },
    person_seal_test_support::TestPersonKeyServiceV1,
    StoreConfig,
};
use zeroize::Zeroizing;

use super::tests::{export_admission_of, fresh_export_commit, MustV1};
use super::*;
use crate::mode_profile::{test_bound_host, GatewayModeProfileIdV1};

const RUNS: usize = 5;
/// An operation stops repeating once its runs took this long together.
const REPEAT_CAP: Duration = Duration::from_secs(150);
const APPEND: usize = 8_192;
const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

const EVENTS_ONLY: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: false,
    ensemble: false,
};

/// Every limit lifted, except the 8 MiB of one member.
const LIFTED: ExportLimitsV1 = ExportLimitsV1 {
    data_members: MAX_EXPORT_DATA_MEMBERS_V1,
    bytes: usize::MAX,
    read_bytes: u64::MAX,
    mode_profiles: MAX_EXPORT_MODE_PROFILES_V1,
    exports: 100_000,
    per_minute: u32::MAX,
    build_budget: Duration::from_secs(3_600),
    replay_read_bytes: u64::MAX,
    replay_time: Duration::from_secs(3_600),
    replay_records_bytes: MAX_EXPORT_REPLAY_RECORDS_BYTES_V1,
};

/// The byte limits of the draft, without its deadline.
const DRAFT_BYTES: ExportLimitsV1 = ExportLimitsV1 {
    bytes: SIXTEEN_MIB,
    read_bytes: SIXTEEN_MIB as u64,
    ..LIFTED
};

/// The person keys of the test build without any cipher: the same commands,
/// the same key lookups and hashes, and every byte stored as it is.
struct PlainKeys;

struct PlainSession;

impl PersonSealPortV1 for PlainKeys {
    fn person_key(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        row: Option<&ResidentKeyRowV1>,
    ) -> Result<PersonKeyRefV1, PersonSealErrorV1> {
        TestPersonKeyServiceV1.person_key(person, epoch, row)
    }

    fn lend(
        &self,
        _key: &PersonKeyRefV1,
    ) -> Result<Box<dyn PersonSealSessionV1>, PersonSealErrorV1> {
        Ok(Box::new(PlainSession))
    }
}

impl PersonSealSessionV1 for PlainSession {
    fn seal_event(
        &self,
        _event: &PersonEventHeaderV1<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        Ok(payload.to_vec())
    }

    fn open_event(
        &self,
        _event: &PersonEventHeaderV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        Ok(Zeroizing::new(sealed.to_vec()))
    }

    fn seal_record(
        &self,
        _record: &PersonRecordRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        Ok(values.to_vec())
    }

    fn open_record(
        &self,
        _record: &PersonRecordRefV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        Ok(Zeroizing::new(sealed.to_vec()))
    }

    fn seal_column(
        &self,
        _column: PersonColumnV1,
        _digest: &[u8; 32],
    ) -> Result<[u8; 48], PersonSealErrorV1> {
        Err(PersonSealErrorV1::Unavailable)
    }

    fn open_column(
        &self,
        _column: PersonColumnV1,
        _sealed: &[u8],
    ) -> Result<[u8; 32], PersonSealErrorV1> {
        Err(PersonSealErrorV1::Unavailable)
    }

    fn room_request_mac(&self, digest: &[u8; 32]) -> Result<[u8; 32], PersonSealErrorV1> {
        Ok(*digest)
    }

    fn seal_tick(
        &self,
        _tick: &PersonTickRefV1,
    ) -> Result<Box<dyn PersonTickWriterV1 + '_>, PersonSealErrorV1> {
        Err(PersonSealErrorV1::Unavailable)
    }

    fn open_tick(
        self: std::rc::Rc<Self>,
        _tick: &PersonTickRefV1,
        _salt: &PersonRecordSaltV1,
    ) -> Result<Box<dyn PersonTickReaderV1>, PersonSealErrorV1> {
        Err(PersonSealErrorV1::Unavailable)
    }
}

fn say(line: &str) {
    writeln!(std::io::stderr().lock(), "{line}").must();
}

fn variable(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn number(name: &str) -> usize {
    variable(name).parse().unwrap_or(0)
}

fn millis(time: Duration) -> f64 {
    time.as_secs_f64() * 1_000.0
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

fn probes() -> [(&'static str, &'static AtomicU64); 13] {
    [
        ("claim_scan", &probe::SCAN),
        ("pins_cut_listing", &probe::PINS),
        ("read_and_open", &probe::READ),
        ("cipher", &CIPHER_NANOS),
        ("key_lend", &LEND_NANOS),
        ("encode_rows_member_digest", &probe::MEMBER),
        ("epoch_lookups", &probe::EPOCH),
        ("seal_and_fold", &probe::SEAL),
        ("fold_loop", &EXPORT_FOLD_LOOP_NANOS),
        ("fold_end", &EXPORT_FOLD_FINAL_NANOS),
        ("claim_append", &probe::APPEND),
        ("replay_records", &probe::RECORDS),
        ("manifest", &probe::MANIFEST),
    ]
}

/// The values of each named part over the runs of one operation.
#[derive(Default)]
struct Series(Vec<(String, Vec<f64>)>);

impl Series {
    fn add(&mut self, part: &str, value: f64) {
        match self.0.iter_mut().find(|(name, _)| name == part) {
            Some((_, values)) => values.push(value),
            None => self.0.push((part.to_owned(), vec![value])),
        }
    }

    fn print(&mut self, case: &str, operation: &str) {
        for (part, values) in &mut self.0 {
            values.sort_by(f64::total_cmp);
            let count = values.len();
            say(&format!(
                "M|{case}|{operation}|{part}|{:.2}|{:.2}|{:.2}|{count}",
                values[count / 2],
                values[0],
                values[count - 1],
            ));
        }
    }
}

/// Run `work` five times, or fewer once they pass the cap, and print the
/// median of its wall time, of each probe and of the peak resident size.
fn measured<T>(case: &str, operation: &str, mut work: impl FnMut(usize) -> T) -> T {
    let mut series = Series::default();
    let mut spent = Duration::ZERO;
    let mut run = 0;
    loop {
        for (_, slot) in probes() {
            slot.store(0, Ordering::Relaxed);
        }
        CIPHER_CALLS.store(0, Ordering::Relaxed);
        reset_peak();
        let before = status_mib("VmRSS");
        let started = Instant::now();
        let out = work(run);
        let wall = started.elapsed();
        let peak = status_mib("VmHWM");
        series.add("wall", millis(wall));
        for (name, slot) in probes() {
            let value = slot.load(Ordering::Relaxed);
            if value != 0 {
                series.add(name, millis(Duration::from_nanos(value)));
            }
        }
        let calls = CIPHER_CALLS.load(Ordering::Relaxed);
        series.add("cipher_calls", calls.to_string().parse().unwrap_or(0.0));
        series.add("rss_before_mib", before);
        series.add("rss_peak_mib", peak);
        spent += wall;
        run += 1;
        if run == RUNS || spent >= REPEAT_CAP {
            series.print(case, operation);
            return out;
        }
    }
}

struct Bench {
    case: String,
    host: ErasureExecutionHostV1,
    actor: EntityId,
    directory: tempfile::TempDir,
}

fn bench() -> Bench {
    let case = format!(
        "{}-{}-{}-per{}-{}",
        variable("M_CASE"),
        variable("M_ROWS"),
        number("M_EVENTS"),
        number("M_PER"),
        variable("M_KEYS"),
    );
    let directory = tempfile::tempdir().must();
    let path = directory.path().join("exports.db");
    let path = path.to_str().ok_or("path").must().to_owned();
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    let keys: Arc<dyn PersonSealPortV1> = if variable("M_KEYS") == "plain" {
        Arc::new(PlainKeys)
    } else {
        Arc::new(TestPersonKeyServiceV1)
    };
    host.hand_person_keys_for_measurement(Some(keys)).must();
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    let actor = EntityId::new();
    host.assign_test_person_key(actor).must();
    Bench {
        case,
        host,
        actor,
        directory,
    }
}

impl Bench {
    /// `events` Events of `draft` on new roots of the actor, `per` to each.
    fn seed(&mut self, draft: &EventDraft, events: usize, per: usize) -> Vec<TimelineId> {
        let mut made = Vec::new();
        let mut left = events;
        while left > 0 {
            let timeline = self
                .host
                .command_sender()
                .must()
                .create_owned_timeline("t", self.actor)
                .must()
                .id();
            let mut here = per.min(left);
            left -= here;
            while here > 0 {
                let drafts = vec![draft.clone(); here.min(APPEND)];
                here -= drafts.len();
                self.host
                    .command_sender()
                    .must()
                    .append(timeline, &drafts)
                    .must();
            }
            made.push(timeline);
        }
        made
    }

    /// A small Event of another entity (withheld) or of the actor (kept),
    /// with 1 payload byte and the type `note.kept`.
    fn note(&self, rows: &str) -> EventDraft {
        let entity = if rows == "kept" {
            self.actor
        } else {
            EntityId::new()
        };
        EventDraft::new(
            entity,
            Kind::new("note.kept"),
            CanonicalBytes::from_vec(vec![7]),
        )
    }

    fn admission(limits: ExportLimitsV1, seal: bool) -> ExportAdmissionV1 {
        let release = seal.then(|| ExportReplayReleaseV1 {
            epf1: draft_execution_profile_bytes_v1("replay-v1").must(),
            tps1: b"trust-policy".to_vec(),
            continuity: None,
            evaluator_digest: [7; 32],
        });
        ExportAdmissionV1 {
            release,
            ..export_admission_of(limits)
        }
    }

    fn admit(&mut self, key: &str, limits: ExportLimitsV1, seal: bool) -> ExportResult<EventId> {
        let commit = fresh_export_commit(self.actor, key, EVENTS_ONLY);
        let admission = Self::admission(limits, seal);
        commit_subject_export(&mut self.host, &commit, &admission, Instant::now())
            .map(|admitted| admitted.export_id)
    }

    fn page(&mut self, export_id: EventId) -> SubjectExportPageV1 {
        let read = ExportPageReadV1 {
            export_id,
            principal_id: super::tests::PRINCIPAL,
            actor: self.actor,
            cursor: None,
        };
        read_subject_export_page(&mut self.host, &read, &LIFTED, Instant::now()).must()
    }

    fn meta(&mut self, timeline: TimelineId) -> TimelineMeta {
        self.host
            .read_fenced(|reads| reads.timeline(timeline))
            .must()
            .ok_or("no Timeline")
            .must()
            .meta
    }

    fn read(&mut self, meta: &TimelineMeta, head: u64) -> ExportTimelineReadV1 {
        let mut budget = ExportReadBudgetV1 {
            deadline: Instant::now() + Duration::from_secs(3_600),
            remaining_read_bytes: u64::MAX,
        };
        probe::timed(&probe::READ, || {
            self.host
                .read_sender()
                .must()
                .read_export_timeline_member(meta, head, &mut budget)
                .must()
        })
    }

    fn epochs(&mut self, timeline: TimelineId, head: u64) -> usize {
        let pinned = ExportCutTimelineV1 {
            id: timeline,
            local_head: head,
            meta: None,
        };
        let binding: &dyn GatewayModeBindingPortV1 = self.host.gateway_mode_binding();
        let mut found = BTreeSet::new();
        probe::timed(&probe::EPOCH, || {
            export_timeline_epochs(
                binding,
                &pinned,
                &mut found,
                (Instant::now() + Duration::from_secs(3_600), &Instant::now),
            )
        })
        .must();
        found.len()
    }

    /// One result over `read`, the own history of a root.
    fn fold(&mut self, timeline: TimelineId, read: &ExportTimelineReadV1) -> u64 {
        let ancestry = self
            .host
            .read_fenced(|reads| reads.fork_ancestry(timeline))
            .must();
        let mut reducers = replay::world_reducers().must();
        reducers
            .projections
            .bind_erasure_gate(self.host.containment_gate());
        export_timeline_result_v1(
            &mut reducers.projections,
            timeline,
            &ancestry,
            &read.events,
            || true,
        )
        .must()
        .event_count
    }

    /// The plan the bundled `SQLite` picks for the store's visibility query.
    fn visibility_plan(&self, timeline: TimelineId) {
        let store = self.directory.path().join("exports.db");
        let connection = rusqlite::Connection::open(store).must();
        let query = format!(
            "EXPLAIN QUERY PLAN {}",
            pos_store::sqlite::geographic_query_for_measurement()
        );
        let mut statement = connection.prepare(&query).must();
        let id = timeline.to_string();
        let steps = statement
            .query_map([id.as_str()], |row| row.get::<_, String>(3))
            .must()
            .map(MustV1::must)
            .collect::<Vec<_>>();
        say(&format!(
            "M|{}|plan|sqlite={} steps={}",
            self.case,
            rusqlite::version(),
            steps.join(" / ")
        ));
    }

    /// Read every own Event of the cut again, one Timeline at a time, as the
    /// creation fold of a stepped build has to.
    fn reread(&mut self, cut: &[(TimelineId, u64)]) {
        for &(timeline, head) in cut {
            let meta = self.meta(timeline);
            drop(self.read(&meta, head));
        }
    }

    /// One call and one step of 2,048 Events on `timeline`, part by part.
    fn step_parts(&mut self, timeline: TimelineId, head: u64) {
        let case = self.case.clone();
        let meta = self.meta(timeline);
        let chunk = head.min(256);
        let step = head.min(2_048);
        measured(&case, &format!("call_{chunk}"), |_| {
            drop(self.read(&meta, chunk));
        });
        let read = measured(&case, &format!("read_{step}"), |_| self.read(&meta, step));
        measured(&case, &format!("epochs_{step}"), |_| {
            self.epochs(timeline, step)
        });
        let actor = self.actor;
        measured(&case, &format!("step_{step}"), |_| {
            let read = self.read(&meta, step);
            self.epochs(timeline, step);
            let rows = export_event_rows_v1(&read.events, step, actor).must();
            probe::timed(&probe::MEMBER, || {
                export_rows_member(&meta, actor, rows, &LIFTED)
                    .must()
                    .bytes
                    .map_or(0, |bytes| bytes.len())
            })
        });
        measured(&case, &format!("fold_{step}"), |_| {
            self.fold(timeline, &read)
        });
        if head > 2_048 {
            let whole = self.read(&meta, head);
            measured(&case, &format!("fold_timeline_{head}"), |_| {
                self.fold(timeline, &whole)
            });
        }
    }
}

/// Whole builds of one cut, and one call and one step of it.
fn build_case() {
    let mut bench = bench();
    let case = bench.case.clone();
    let events = number("M_EVENTS");
    let per = number("M_PER");
    let rows = variable("M_ROWS");
    let draft = bench.note(&rows);
    let seeding = Instant::now();
    let timelines = bench.seed(&draft, events, per);
    say(&format!(
        "M|{case}|seed|timelines={} seconds={:.1}",
        timelines.len(),
        seeding.elapsed().as_secs_f64()
    ));

    let export_id = measured(&case, "admit", |run| {
        bench.admit(&format!("a{run}"), LIFTED, false).must()
    });
    let page = measured(&case, "page", |_| bench.page(export_id));
    let bytes: u64 = page
        .members
        .iter()
        .filter(|member| member.index > 0)
        .filter_map(|member| member.content.map(|content| content.byte_size))
        .sum();
    say(&format!(
        "M|{case}|size|members={} data_member_bytes_first_page={bytes} epochs={}",
        page.member_count,
        page.claim.produced_under_epochs.len()
    ));

    let sealed_id = measured(&case, "admit_with_records", |run| {
        bench.admit(&format!("s{run}"), LIFTED, true).must()
    });
    let page = measured(&case, "page_with_records", |_| bench.page(sealed_id));
    say(&format!(
        "M|{case}|size|members_with_records={}",
        page.member_count
    ));

    let mut left = events;
    let cut: Vec<(TimelineId, u64)> = timelines
        .iter()
        .copied()
        .map(|timeline| {
            let head = per.min(left);
            left -= head;
            (timeline, u64::try_from(head).must())
        })
        .collect();
    measured(&case, "reread_cut", |_| bench.reread(&cut));
    measured(&case, "create_and_reread", |run| {
        drop(bench.admit(&format!("r{run}"), LIFTED, true).must());
        bench.reread(&cut);
    });

    if let Some(&first) = timelines.first() {
        bench.visibility_plan(first);
        bench.step_parts(first, u64::try_from(per.min(events)).must());
    }

    let fits = refusal_of(bench.admit("fits", DRAFT_BYTES, false));
    let extra = bench.note(&rows);
    drop(bench.seed(&extra, 256, 256));
    let over = refusal_of(bench.admit("over", DRAFT_BYTES, false));
    say(&format!(
        "M|{case}|draft_16MiB|at_{events}={fits}; with_256_more={over}"
    ));
}

fn refusal_of(result: ExportResult<EventId>) -> String {
    result.map_or_else(|error| format!("{error:?}"), |_| "admitted".to_owned())
}

/// The cut listing and the claim scan with 1,023 claims held.
fn pin_case() {
    let mut bench = bench();
    let case = bench.case.clone();
    let draft = bench.note("withheld");
    let events = number("M_EVENTS");
    let per = number("M_PER");
    let mut left = events;
    let cut: Vec<(TimelineId, u64)> = bench
        .seed(&draft, events, per)
        .into_iter()
        .map(|timeline| {
            let head = per.min(left);
            left -= head;
            (timeline, u64::try_from(head).must())
        })
        .collect();
    measured(&case, "admit_one_claim", |run| {
        bench.admit(&format!("a{run}"), LIFTED, false).must()
    });
    let payload = scan_subject_exports(&mut bench.host)
        .must()
        .events
        .first()
        .ok_or("no claim")
        .must()
        .payload
        .as_slice()
        .to_vec();
    say(&format!("M|{case}|size|claim_bytes={}", payload.len()));
    let present = scan_subject_exports(&mut bench.host).must().events.len();
    for index in present..1_023 {
        let entity = export_claim_entity_v1(&pos_runtime::subject_export_claim_key_v1(
            super::tests::PRINCIPAL,
            bench.actor,
            &format!("copy-{index}"),
        ));
        drop(super::tests::append_export_event(
            &mut bench.host,
            subject_exports_timeline(),
            entity,
            SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
            payload.clone(),
        ));
    }
    let commit = fresh_export_commit(bench.actor, "new", EVENTS_ONLY);
    let held = measured(&case, "claim_scan_full", |_| {
        let scan = scan_subject_exports(&mut bench.host).must();
        let roots = export_roots(&mut bench.host).must();
        assert!(find_export_claim(&scan.events, &commit, &roots)
            .must()
            .is_none());
        scan.events.len()
    });
    let members = measured(&case, "cut_listing", |_| {
        let admission = Bench::admission(LIFTED, false);
        let roots = export_roots(&mut bench.host).must();
        export_full_cut(
            &mut bench.host,
            &commit,
            (&admission.excluded, &roots),
            &LIFTED,
        )
        .must()
        .export_cut_len()
    });
    say(&format!("M|{case}|size|claims={held} members={members}"));
    measured(&case, "admit_full_exports", |run| {
        bench.admit(&format!("f{run}"), LIFTED, false).must()
    });
    if members <= 1_022 {
        measured(&case, "create_and_reread", |run| {
            drop(bench.admit(&format!("r{run}"), LIFTED, true).must());
            bench.reread(&cut);
        });
    }
    if let Some(&(first, _)) = cut.first() {
        bench.visibility_plan(first);
    }
}

/// One call over Events of 256 KiB, by the number of Events in it.
fn payload_case() {
    let mut bench = bench();
    let case = bench.case.clone();
    let draft = EventDraft::new(
        bench.actor,
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(vec![7; 262_144]),
    );
    let timelines = bench.seed(&draft, 256, 256);
    let timeline = *timelines.first().ok_or("no Timeline").must();
    let meta = bench.meta(timeline);
    for head in [8, 256] {
        measured(&case, &format!("call_{head}_of_256KiB"), |_| {
            drop(bench.read(&meta, head));
        });
    }
}

/// A fold with a Reducer that keeps State: the actor's world observations.
fn observation_case() {
    let mut bench = bench();
    let case = bench.case.clone();
    let observation = WorldObservationV1 {
        body_entity_id: bench.actor,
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
    say(&format!(
        "M|{case}|size|observation_payload_bytes={}",
        observation.as_slice().len()
    ));
    let draft = EventDraft::new(
        bench.actor,
        Kind::new(EVENT_TYPE_OBSERVATION_V1),
        observation,
    );
    let timelines = bench.seed(&draft, 8_192, 8_192);
    let timeline = *timelines.first().ok_or("no Timeline").must();
    bench.step_parts(timeline, 8_192);
}

#[test]
#[ignore = "a measurement, run by its own workflow"]
fn measure_2035() {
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
    match variable("M_CASE").as_str() {
        "build" => build_case(),
        "pin" => pin_case(),
        "payload" => payload_case(),
        "observation" => observation_case(),
        other => say(&format!("M|unknown case {other}")),
    }
}

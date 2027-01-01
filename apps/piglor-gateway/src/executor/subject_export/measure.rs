//! Throwaway measurement of the export series; this branch is never merged.
//! One process measures one case, named by `M_CASE`. Every result line is
//! `M|case|item|metric|median|min|max|runs`.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use pos_conformance::draft_execution_profile_bytes_v1;
use pos_core::{
    subject_exports_timeline, CanonicalBytes, CorrelationId, EntityId, ErasureContainmentGateV1,
    ErasureRecoveryLimitsV1, EventDraft, EventId, EventStore as _, GatewayRevisionBlindV1,
    GatewayRevisionKeyV1, GatewayRevisionKindV1, Kind, TimelineId, TimelineMeta,
};
use pos_runtime::{
    decode_export_events_member_v1, decode_export_revision_member_v1, export_claim_entity_v1,
    export_successor_correlation_v1, subject_export_claim_key_v1, ErasureCoordinatorCompositionV1,
    ErasureExecutionHostV1, ExportEventRowV1, ExportPositionV1,
};
use pos_store::{sqlite::SqliteStore, StoreConfig};
use ulid::Ulid;

use super::replay::{export_fold_step, plan_export_fold, ExportFoldProgressV1};
use super::tests::{export_admission_of, fresh_export_commit, MustV1, BOTH, EVENTS, PRINCIPAL};
use super::*;
use crate::{
    executor::decision_preview::tests::raw_revision,
    mode_profile::{test_attach_host, test_binding, test_bound_host, GatewayModeProfileIdV1},
    revision::{GatewayRevisionFamilyV1, PreferenceFamily},
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
};

const RUNS: usize = 5;
const MIB: usize = 1024 * 1024;
const MARKER: &[u8] = b"PLAINTEXT-MARKER";

const REVISIONS: ExportIncludeV1 = ExportIncludeV1 {
    events: false,
    revisions: true,
    ensemble: false,
};

/// The served limits with the per-minute quota lifted, so that runs repeat.
const LIMITS: ExportLimitsV1 = ExportLimitsV1 {
    per_minute: u32::MAX,
    ..ExportLimitsV1::SERVED
};

fn say(line: &str) {
    writeln!(std::io::stderr().lock(), "{line}").must();
}

fn variable(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn number(name: &str, fallback: usize) -> usize {
    variable(name).parse().unwrap_or(fallback)
}

fn ms(time: Duration) -> f64 {
    time.as_secs_f64() * 1_000.0
}

fn counted(count: usize) -> f64 {
    count.to_string().parse().must()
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

fn reset_peak() {
    drop(std::fs::write("/proc/self/clear_refs", "5"));
}

/// The values of each item and metric, in the order first seen.
struct Stats {
    case: String,
    values: Vec<((String, String), Vec<f64>)>,
}

impl Stats {
    fn new() -> Self {
        let records = if variable("M_SEAL") == "1" {
            "-records"
        } else {
            ""
        };
        Self {
            case: format!("{}{}{records}", variable("M_CASE"), variable("M_PAYLOAD")),
            values: Vec::new(),
        }
    }

    fn add(&mut self, item: &str, metric: &str, value: f64) {
        let key = (item.to_owned(), metric.to_owned());
        match self.values.iter_mut().find(|(name, _)| *name == key) {
            Some((_, values)) => values.push(value),
            None => self.values.push((key, vec![value])),
        }
    }

    fn timed<T>(&mut self, item: &str, metric: &str, work: impl FnOnce() -> T) -> T {
        let at = Instant::now();
        let out = work();
        self.add(item, metric, ms(at.elapsed()));
        out
    }

    fn print(&mut self) {
        for ((item, metric), values) in &mut self.values {
            values.sort_by(f64::total_cmp);
            let count = values.len();
            say(&format!(
                "M|{}|{item}|{metric}|{:.3}|{:.3}|{:.3}|{count}",
                self.case,
                values[count / 2],
                values[0],
                values[count - 1],
            ));
        }
        self.values.clear();
    }

    fn note(&self, text: &str) {
        say(&format!("M|{}|note|{text}", self.case));
    }
}

struct Bench {
    host: ErasureExecutionHostV1,
    actor: EntityId,
    path: String,
    directory: tempfile::TempDir,
}

fn bench() -> Bench {
    let directory = tempfile::tempdir().must();
    let path = directory.path().join("exports.db");
    let path = path.to_str().ok_or("path").must().to_owned();
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    let actor = EntityId::new();
    host.assign_test_person_key(actor).must();
    Bench {
        host,
        actor,
        path,
        directory,
    }
}

impl Bench {
    /// The bytes of the database and its write-ahead log.
    fn database_bytes(&self) -> u64 {
        std::fs::read_dir(self.directory.path())
            .must()
            .map(|entry| entry.must().metadata().must().len())
            .sum()
    }

    /// Whether no payload the actor appended is on disk in the clear.
    fn sealed(&self) -> bool {
        std::fs::read_dir(self.directory.path())
            .must()
            .all(|entry| {
                let bytes = std::fs::read(entry.must().path()).must();
                !bytes.windows(MARKER.len()).any(|window| window == MARKER)
            })
    }
}

fn admission(seal: bool) -> ExportAdmissionV1 {
    let release = seal.then(|| ExportReplayReleaseV1 {
        epf1: draft_execution_profile_bytes_v1("replay-v1").must(),
        tps1: b"trust-policy".to_vec(),
        continuity: None,
        evaluator_digest: [7; 32],
    });
    ExportAdmissionV1 {
        release,
        ..export_admission_of(LIMITS)
    }
}

/// One volume, step by step, with the time of each part of it under `item`.
fn commit(
    host: &mut ErasureExecutionHostV1,
    request: &ExportCommitV1,
    seal: bool,
    stats: &mut Stats,
    item: &str,
) -> AdmittedExportV1 {
    let admission = admission(seal);
    reset_peak();
    let before = status_mib("VmRSS");
    let started = Instant::now();
    let pin = stats.timed(item, "pin_ms", || {
        pin_new_export(host, request, &admission, Instant::now()).must()
    });
    let ExportPinV1::Build(mut new) = pin else {
        say("M|error|the request was a retry");
        std::process::exit(1);
    };
    let mut steps = 0_usize;
    let mut longest = Duration::ZERO;
    let mut hashing = Duration::ZERO;
    let built = Instant::now();
    loop {
        let at = Instant::now();
        let done = new.build.step(host).must();
        longest = longest.max(at.elapsed());
        steps += 1;
        let at = Instant::now();
        new.build.hash_parts();
        hashing += at.elapsed();
        if done {
            break;
        }
    }
    stats.add(item, "build_ms", ms(built.elapsed()));
    stats.add(item, "steps", counted(steps));
    stats.add(item, "longest_step_ms", ms(longest));
    stats.add(item, "hash_parts_ms", ms(hashing));
    new.drop_release_without_whole_timeline();
    if new.release.is_some() {
        let folding = Instant::now();
        let mut longest = Duration::ZERO;
        let mut fold = plan_export_fold(&mut new).must();
        while let Some(mut timeline) = fold.next_timeline().must() {
            loop {
                let at = Instant::now();
                let step = export_fold_step(host, &mut timeline, &fold.context()).must();
                longest = longest.max(at.elapsed());
                fold.count(step);
                match step.progress {
                    ExportFoldProgressV1::More => {}
                    ExportFoldProgressV1::Folded => {
                        let at = Instant::now();
                        let ended = fold.ending(timeline).end().must();
                        longest = longest.max(at.elapsed());
                        fold.add(ended);
                        break;
                    }
                    ExportFoldProgressV1::Skipped(reason) => {
                        fold.skip(timeline.timeline(), reason);
                        break;
                    }
                }
            }
        }
        new.folded = Some(fold.into_folded());
        stats.add(item, "fold_ms", ms(folding.elapsed()));
        stats.add(item, "longest_fold_step_ms", ms(longest));
    }
    let admitted = stats.timed(item, "final_ms", || {
        finish_new_export(host, request, &admission, *new, Instant::now()).must()
    });
    stats.add(item, "total_ms", ms(started.elapsed()));
    stats.add(item, "rss_before_mib", before);
    stats.add(item, "rss_peak_mib", status_mib("VmHWM"));
    stats.add(item, "timelines", counted(admitted.claim.timelines.len()));
    stats.add(item, "revisions", counted(admitted.claim.revisions.len()));
    admitted
}

fn follow_on(
    actor: EntityId,
    key: &str,
    include: ExportIncludeV1,
    previous: EventId,
) -> ExportCommitV1 {
    ExportCommitV1 {
        continue_from: Some(previous),
        ..fresh_export_commit(actor, key, include)
    }
}

/// Every volume of one new series, each timed under `volume` and the whole
/// series under `series`.
fn series(
    bench: &mut Bench,
    key: &str,
    include: ExportIncludeV1,
    seal: bool,
    stats: &mut Stats,
) -> Vec<AdmittedExportV1> {
    let started = Instant::now();
    let mut volumes = vec![commit(
        &mut bench.host,
        &fresh_export_commit(bench.actor, key, include),
        seal,
        stats,
        "volume 1",
    )];
    loop {
        let Some(previous) = volumes
            .last()
            .filter(|volume| volume.claim.series.next.is_some())
            .map(|volume| volume.export_id)
        else {
            break;
        };
        let number = volumes.len() + 1;
        let request = follow_on(bench.actor, &format!("{key}-{number}"), include, previous);
        let item = format!("volume {number}");
        volumes.push(commit(&mut bench.host, &request, seal, stats, &item));
    }
    stats.add("series", "total_ms", ms(started.elapsed()));
    stats.add("series", "volumes", counted(volumes.len()));
    volumes
}

fn page(bench: &mut Bench, export_id: EventId) -> SubjectExportPageV1 {
    let read = ExportPageReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor: bench.actor,
        cursor: None,
    };
    read_subject_export_page(&mut bench.host, &read, &LIMITS, Instant::now()).must()
}

fn member(bench: &mut Bench, export_id: EventId, index: u64) -> Vec<u8> {
    let read = ExportMemberReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor: bench.actor,
        index,
    };
    build_subject_export_member(&mut bench.host, &read, &LIMITS, Instant::now()).must()
}

/// Every build step of one read, with the longest of them.
fn read_steps(
    host: &mut ErasureExecutionHostV1,
    build: &mut ExportBuildV1,
    stats: &mut Stats,
    (item, prefix): (&str, &str),
) {
    let mut steps = 0_usize;
    let mut longest = Duration::ZERO;
    loop {
        let at = Instant::now();
        let done = build.step(host).must();
        longest = longest.max(at.elapsed());
        steps += 1;
        build.hash_parts();
        if done {
            break;
        }
    }
    stats.add(item, &format!("{prefix}_steps"), counted(steps));
    stats.add(item, &format!("{prefix}_longest_step_ms"), ms(longest));
}

/// Time the page read and the reads of member 0 and of member 1 of
/// `export_id`, and each store command of the first two.
fn reads(bench: &mut Bench, export_id: EventId, stats: &mut Stats, item: &str) {
    for _ in 0..RUNS {
        reset_peak();
        let read = ExportPageReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor: bench.actor,
            cursor: None,
        };
        let host = &mut bench.host;
        let started = Instant::now();
        let (stored, mut build) = stats.timed(item, "page_pin_ms", || {
            pin_export_page(host, &read, &LIMITS, Instant::now()).must()
        });
        read_steps(host, &mut build, stats, (item, "page"));
        let listed = stats.timed(item, "page_final_ms", || {
            finish_export_page(host, &read, &stored, build).must()
        });
        stats.add(item, "page_ms", ms(started.elapsed()));
        stats.add(item, "page_rss_peak_mib", status_mib("VmHWM"));
        stats.add(
            item,
            "members",
            listed.member_count.to_string().parse().must(),
        );
        let read = ExportMemberReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor: bench.actor,
            index: 0,
        };
        let started = Instant::now();
        let (stored, mut build) = stats.timed(item, "member_0_pin_ms", || {
            pin_export_member(host, &read, &LIMITS, Instant::now()).must()
        });
        read_steps(host, &mut build, stats, (item, "member_0"));
        stats.timed(item, "member_0_final_ms", || {
            finish_export_member(host, &stored, read.index, build).must()
        });
        stats.add(item, "member_0_ms", ms(started.elapsed()));
        if listed.member_count > 1 {
            stats.timed(item, "member_1_ms", || member(bench, export_id, 1));
        }
    }
}

/// What was appended, and what the members of the volumes hold.
#[derive(Default)]
struct Items {
    heads: BTreeMap<TimelineId, u64>,
    kept: BTreeSet<u64>,
    withheld: u64,
    revisions: BTreeSet<GatewayRevisionKeyV1>,
    revision_count: usize,
    payload_bytes: u64,
}

#[derive(Default)]
struct Seeder {
    items: Items,
    counter: u64,
}

impl Seeder {
    fn timeline(bench: &mut Bench) -> TimelineId {
        bench
            .host
            .command_sender()
            .must()
            .create_owned_timeline("t", bench.actor)
            .must()
            .id()
    }

    /// `count` Events of `length` payload bytes on `timeline`, the actor's
    /// own when `kept`.
    fn events(
        &mut self,
        bench: &mut Bench,
        timeline: TimelineId,
        count: usize,
        length: usize,
        kept: bool,
    ) {
        let entity = if kept { bench.actor } else { EntityId::new() };
        let batch = (32 * MIB / length.max(1)).clamp(1, 4_096);
        let mut left = count;
        while left > 0 {
            let here = batch.min(left);
            left -= here;
            let mut drafts = Vec::with_capacity(here);
            for _ in 0..here {
                self.counter += 1;
                let mut payload = vec![7_u8; length];
                payload[..8].copy_from_slice(&self.counter.to_le_bytes());
                if kept && length >= 8 + MARKER.len() {
                    payload[8..8 + MARKER.len()].copy_from_slice(MARKER);
                }
                if kept {
                    self.items.kept.insert(self.counter);
                    self.items.payload_bytes += u64::try_from(length).must();
                } else {
                    self.items.withheld += 1;
                }
                drafts.push(EventDraft::new(
                    entity,
                    Kind::new("note.kept"),
                    CanonicalBytes::from_vec(payload),
                ));
            }
            bench
                .host
                .command_sender()
                .must()
                .append(timeline, &drafts)
                .must();
            *self.items.heads.entry(timeline).or_default() += u64::try_from(here).must();
        }
    }

    /// `count` Preference revisions of about `length` content bytes.
    fn revisions(&mut self, bench: &mut Bench, count: usize, length: usize) {
        for _ in 0..count {
            let id = Ulid::generate();
            let bytes = preference_content(bench.actor, id, length);
            self.items.payload_bytes += u64::try_from(bytes.len()).must();
            raw_revision(
                &mut bench.host,
                GatewayRevisionKindV1::Preference,
                id,
                bench.actor,
                bytes,
            )
            .must();
            self.items.revision_count += 1;
        }
    }
}

fn preference_content(actor: EntityId, id: Ulid, length: usize) -> Vec<u8> {
    let content = (
        PreferenceFamily::SCHEMA_ID,
        1_u64,
        id.to_string(),
        1_u64,
        None::<u64>,
        actor.to_string(),
        vec![("q".repeat(length), 500_000_i64)],
        GatewayRevisionBlindV1::new([7; 32]),
    );
    let mut bytes = Vec::new();
    ciborium::into_writer(&content, &mut bytes).must();
    bytes
}

/// The largest dimension length the revision store accepts, found on a store
/// of its own.
fn largest_dimension() -> usize {
    let mut probe = bench();
    let (mut low, mut high) = (1_usize, 65_536_usize);
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        let id = Ulid::generate();
        let bytes = preference_content(probe.actor, id, middle);
        let stored = raw_revision(
            &mut probe.host,
            GatewayRevisionKindV1::Preference,
            id,
            probe.actor,
            bytes,
        );
        match stored {
            Ok(_) => low = middle,
            Err(_) => high = middle - 1,
        }
    }
    low
}

/// Read every data member of every volume, and check that their union is what
/// was appended.
fn union(bench: &mut Bench, volumes: &[AdmittedExportV1], wanted: &Items, stats: &mut Stats) {
    let mut seen = Items::default();
    let mut ranges: BTreeMap<TimelineId, Vec<(u64, u64)>> = BTreeMap::new();
    let mut twice = 0_u64;
    let mut other = 0_u64;
    let mut members = 0_u64;
    let started = Instant::now();
    reset_peak();
    for volume in volumes {
        let listed = page(bench, volume.export_id);
        for index in 1..listed.member_count {
            let bytes = member(bench, volume.export_id, index);
            members += 1;
            if let Ok(part) = decode_export_events_member_v1(&bytes, bench.actor) {
                let count = u64::try_from(part.rows.len()).must();
                ranges
                    .entry(part.timeline_id)
                    .or_default()
                    .push((part.first_local_seq, count));
                for row in &part.rows {
                    match row {
                        ExportEventRowV1::Kept(event) => {
                            let mut counter = [0; 8];
                            counter.copy_from_slice(&event.payload[..8]);
                            if !seen.kept.insert(u64::from_le_bytes(counter)) {
                                twice += 1;
                            }
                        }
                        ExportEventRowV1::Withheld(_) => seen.withheld += 1,
                    }
                }
            } else if let Ok(revision) = decode_export_revision_member_v1(&bytes, bench.actor) {
                if !seen.revisions.insert(revision.key) {
                    twice += 1;
                }
            } else {
                other += 1;
            }
        }
    }
    let mut whole = true;
    for (timeline, parts) in &mut ranges {
        parts.sort_unstable();
        let mut next = 1;
        for &(first, count) in parts.iter() {
            whole &= first == next;
            next += count;
        }
        whole &= wanted.heads.get(timeline) == Some(&(next - 1));
    }
    let equal = whole
        && ranges.len() == wanted.heads.len()
        && seen.kept == wanted.kept
        && seen.withheld == wanted.withheld
        && seen.revisions.len() == wanted.revision_count
        && twice == 0;
    stats.add("union", "read_all_members_ms", ms(started.elapsed()));
    stats.add("union", "rss_peak_mib", status_mib("VmHWM"));
    stats.note(&format!(
        "union equals store: {equal}; members={members} other={other} twice={twice} \
         timelines={}/{} kept={}/{} withheld={}/{} revisions={}/{} payload_bytes={}",
        ranges.len(),
        wanted.heads.len(),
        seen.kept.len(),
        wanted.kept.len(),
        seen.withheld,
        wanted.withheld,
        seen.revisions.len(),
        wanted.revision_count,
        wanted.payload_bytes,
    ));
}

/// Item 1: a volume that builds a nearly full Timeline and drops it.
fn drop_case(stats: &mut Stats) {
    let length = number("M_PAYLOAD", 1_024);
    let full = if length > 100_000 { 62 } else { 14_400 };
    let small = MIB / (length + 73);
    let mut bench = bench();
    let mut seeder = Seeder::default();
    let ids = [1_u128, 2].map(|id| TimelineId::from_ulid(Ulid(id)));
    for (id, count) in ids.into_iter().zip([small, full]) {
        bench
            .host
            .command_sender()
            .must()
            .create_owned_root_with_id(id, "t", bench.actor)
            .must();
        seeder.events(&mut bench, id, count, length, true);
    }
    stats.note(&format!(
        "first={small} Events, second={full} Events, payload={length}, sealed={}",
        bench.sealed()
    ));
    let seal = variable("M_SEAL") == "1";
    let mut first = None;
    for run in 0..RUNS {
        let volumes = series(&mut bench, &format!("d{run}"), EVENTS, seal, stats);
        let dropped = matches!(
            volumes[0].claim.series.next,
            Some(ExportPositionV1::Timeline(part))
                if part.timeline_id == ids[1] && part.first_local_seq == 1
        );
        stats.note(&format!(
            "volume 1 ended before the second Timeline: {dropped}; volumes={}",
            volumes.len()
        ));
        first.get_or_insert(volumes);
    }
    let volumes = first.ok_or("a series").must();
    union(&mut bench, &volumes, &seeder.items, stats);
    stats.print();
}

/// Item 2: 1,022 revisions of `M_PAYLOAD` content bytes.
fn revision_case(stats: &mut Stats) {
    let asked = number("M_PAYLOAD", 100);
    let length = if asked > 1_000 {
        let largest = largest_dimension();
        stats.note(&format!(
            "asked dimension bytes={asked}, largest stored={largest}, its content bytes={}",
            preference_content(EntityId::new(), Ulid::generate(), largest).len()
        ));
        asked.min(largest)
    } else {
        asked
    };
    let mut bench = bench();
    let mut seeder = Seeder::default();
    seeder.revisions(&mut bench, 1_022, length);
    stats.note(&format!(
        "1022 revisions, content bytes={}, database bytes={}",
        seeder.items.payload_bytes,
        bench.database_bytes()
    ));
    let mut first = None;
    for run in 0..RUNS {
        let volumes = series(&mut bench, &format!("r{run}"), REVISIONS, false, stats);
        first.get_or_insert(volumes);
    }
    let volumes = first.ok_or("a series").must();
    reads(&mut bench, volumes[0].export_id, stats, "read volume 1");
    union(&mut bench, &volumes, &seeder.items, stats);
    stats.print();
}

/// Item 3: the pin step on a store at its Timeline and revision ceilings.
fn pin_case(stats: &mut Stats) {
    let mut bench = bench();
    let mut seeder = Seeder::default();
    seeder.revisions(&mut bench, 4_096, 100);
    let Bench {
        host,
        actor,
        path,
        directory,
    } = bench;
    drop(host);
    // Room under the 65,536 ceiling for the Gateway's own Timelines.
    let timelines = number("M_TIMELINES", 65_500);
    let mut store = SqliteStore::open(&path).must();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .must();
    for _ in 0..timelines {
        store
            .create_timeline_with_meta(TimelineMeta::root_owned("t", actor))
            .must();
    }
    drop(store);
    let opening = Instant::now();
    let host = open_recovered_erasure_host(
        StoreConfig::Sqlite { path: path.clone() },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )
    .must();
    let host = test_attach_host(host, &test_binding(GatewayModeProfileIdV1::Local, []));
    stats.note(&format!(
        "{timelines} Timelines and 4096 revisions; open_ms={:.0}",
        ms(opening.elapsed())
    ));
    let mut bench = Bench {
        host,
        actor,
        path,
        directory,
    };
    // Whether the reopened host, which has no person key file, is what refuses
    // a revisions export.
    key_file_probe(&mut bench, "nokey", stats);
    bench.host.assign_test_person_key(actor).must();
    key_file_probe(&mut bench, "withkey", stats);
    pin_parts(&mut bench, stats);
    stats.print();
    raw_queries(&bench.path, stats);
    stats.print();
    for (name, include) in [("timelines", BOTH), ("revisions", REVISIONS)] {
        let first_item = format!("{name} volume 1");
        let next_item = format!("{name} volume 2");
        let mut firsts = Vec::new();
        for run in 0..RUNS {
            let request = fresh_export_commit(bench.actor, &format!("{name}{run}"), include);
            firsts.push(commit(&mut bench.host, &request, false, stats, &first_item));
        }
        for (run, first) in firsts.iter().enumerate() {
            let request = follow_on(
                bench.actor,
                &format!("{name}{run}-2"),
                include,
                first.export_id,
            );
            stats.note(&format!(
                "{name} volume 1 next={:?}",
                first.claim.series.next
            ));
            commit(&mut bench.host, &request, false, stats, &next_item);
        }
        reads(
            &mut bench,
            firsts[0].export_id,
            stats,
            &format!("{name} read"),
        );
        stats.print();
    }
}

/// One revision load and one revisions-only build, with what each answers.
fn key_file_probe(bench: &mut Bench, label: &str, stats: &Stats) {
    let actor = bench.actor;
    let keys = read_revisions(&mut bench.host, |port| {
        port.gateway_revisions_of_subject(actor, 4_096)
            .map_err(export_revision_failure)
    })
    .ok()
    .unwrap_or_default();
    let key = *keys.first().ok_or("a revision").must();
    let loaded = bench
        .host
        .command_sender()
        .must()
        .with_gateway_revisions(|port| port.load_gateway_revision(key).map(|found| found.is_some()))
        .must();
    stats.note(&format!("{label}: load_gateway_revision={loaded:?}"));
    let request = fresh_export_commit(actor, label, REVISIONS);
    let admission = admission(false);
    let built =
        pin_new_export(&mut bench.host, &request, &admission, Instant::now()).and_then(|pin| {
            match pin {
                ExportPinV1::Build(mut new) => loop {
                    if new.build.step(&mut bench.host)? {
                        break Ok(new.build.members().len());
                    }
                },
                ExportPinV1::Retried(_) => Ok(0),
            }
        });
    stats.note(&format!(
        "{label}: revisions-only build members={:?}",
        built.map_err(|error| format!("{error:?}"))
    ));
}

/// The parts of one pin step of a `BOTH` volume 1, each timed on its own.
fn pin_parts(bench: &mut Bench, stats: &mut Stats) {
    let actor = bench.actor;
    let admission = admission(false);
    for run in 0..RUNS {
        let request = fresh_export_commit(actor, &format!("parts{run}"), BOTH);
        let host = &mut bench.host;
        let roots = stats.timed("parts", "roots_ms", || export_roots(host).must());
        let rooms = stats.timed("parts", "room_timelines_ms", || {
            host.read_fenced(|reads| room_timelines(reads)).must()
        });
        let excluded = admission.excluded.export_excluded_timelines(actor, &roots);
        let left_out = [excluded, rooms].concat();
        let rows = stats.timed("parts", "scope_ms", || {
            host.read_fenced(|reads| {
                reads.export_subject_timeline_scope(actor, &left_out, None, LIMITS.data_members)
            })
            .must()
        });
        let entries = stats.timed("parts", "cut_entries_ms", || {
            export_cut_entries(host, &rows).must()
        });
        stats.timed("parts", "revision_cut_ms", || {
            export_revision_cut(host, &request, (None, 0), &LIMITS).must()
        });
        let mut pins = ExportPinsV1::new(actor);
        stats.timed("parts", "pin_timelines_ms", || {
            for entry in &entries {
                drop(pin_cut_timeline(host, &mut pins, entry, false).must());
            }
        });
        stats.timed("parts", "timeline_reads_ms", || {
            for row in &rows {
                drop(host.read_fenced(|reads| reads.timeline(row.id)).must());
            }
        });
        stats.timed("parts", "timeline_keys_ms", || {
            for row in &rows {
                drop(
                    host.read_sender()
                        .and_then(|mut reads| reads.export_timeline_key(row.id))
                        .must(),
                );
            }
        });
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let holds = stats.timed("parts", "holds_ms", || pins.holds(host, &stop));
        stats.timed("parts", "drop_holds_ms", || drop(holds));
        stats.add("parts", "scope_rows", counted(rows.len()));
        let pin = stats.timed("parts", "whole_pin_ms", || {
            pin_new_export(host, &request, &admission, Instant::now()).must()
        });
        drop(pin);
    }
}

/// The store's Timeline list query with its owner lookup for each row, and one
/// joined query in its place, on a connection of their own.
fn raw_queries(path: &str, stats: &mut Stats) {
    const SCAN: &str = "SELECT id, name, mode, parent_id, fork_seq, head_seq FROM timelines";
    const OWNER: &str = "SELECT owner_id FROM timeline_owners WHERE timeline_id = ?1";
    const JOIN: &str = "SELECT t.id, t.name, t.mode, t.parent_id, t.fork_seq, t.head_seq, \
        o.owner_id FROM timelines t LEFT JOIN timeline_owners o ON o.timeline_id = t.id";
    const NAMED: &str = "SELECT id FROM timelines WHERE instr(name, ?1) = 1";
    let connection = rusqlite::Connection::open(path).must();
    let scan = |sql: &str, joined: bool| {
        let mut statement = connection.prepare(sql).must();
        let mut rows = statement.query([]).must();
        let mut read = Vec::new();
        while let Some(row) = rows.next().must() {
            let id: String = row.get(0).must();
            let name: Option<String> = row.get(1).must();
            let owner: Option<String> = if joined { row.get(6).must() } else { None };
            read.push((id, name, owner));
        }
        read
    };
    for _ in 0..RUNS {
        let rows = stats.timed("sql", "scan_ms", || scan(SCAN, false));
        stats.add("sql", "rows", counted(rows.len()));
        stats.timed("sql", "owner_per_row_ms", || {
            for (id, _, _) in &rows {
                let owner = connection.query_row(OWNER, [id], |row| row.get::<_, String>(0));
                drop(owner);
            }
        });
        stats.timed("sql", "owner_per_row_cached_ms", || {
            for (id, _, _) in &rows {
                let owner = connection
                    .prepare_cached(OWNER)
                    .and_then(|mut found| found.query_row([id], |row| row.get::<_, String>(0)));
                drop(owner);
            }
        });
        drop(stats.timed("sql", "join_ms", || scan(JOIN, true)));
        stats.timed("sql", "named_ms", || {
            let mut statement = connection.prepare(NAMED).must();
            let found = statement
                .query_map(["room:"], |row| row.get::<_, String>(0))
                .must()
                .count();
            assert_eq!(found, 0);
        });
    }
}

/// Item 4: a series over at least 256 MiB of mixed data.
fn full_case(stats: &mut Stats) {
    let mut bench = bench();
    let mut seeder = Seeder::default();
    let seeding = Instant::now();
    // Larger than one volume, of 1 KiB and of 256 KiB Events.
    let timeline = Seeder::timeline(&mut bench);
    seeder.events(&mut bench, timeline, 131_072, 1_024, true);
    let timeline = Seeder::timeline(&mut bench);
    seeder.events(&mut bench, timeline, 256, 262_144, true);
    // Withheld rows only, ended by the read bound.
    let timeline = Seeder::timeline(&mut bench);
    seeder.events(&mut bench, timeline, 200, 262_144, false);
    // 200 Timelines of 256 KiB each, one Event in four withheld.
    for _ in 0..200 {
        let timeline = Seeder::timeline(&mut bench);
        for _ in 0..16 {
            seeder.events(&mut bench, timeline, 3, 4_096, true);
            seeder.events(&mut bench, timeline, 1, 4_096, false);
        }
    }
    // Many small Events.
    let timeline = Seeder::timeline(&mut bench);
    seeder.events(&mut bench, timeline, 100_000, 16, true);
    seeder.revisions(&mut bench, 1_000, 32_768);
    stats.note(&format!(
        "seed_s={:.0} database bytes={} kept payload and revision bytes={} sealed={}",
        seeding.elapsed().as_secs_f64(),
        bench.database_bytes(),
        seeder.items.payload_bytes,
        bench.sealed()
    ));
    let seal = variable("M_SEAL") == "1";
    let mut first = None;
    for run in 0..RUNS {
        let volumes = series(&mut bench, &format!("f{run}"), BOTH, seal, stats);
        first.get_or_insert(volumes);
        stats.note(&format!("series {run} made"));
    }
    stats.print();
    let volumes = first.ok_or("a series").must();
    for (index, volume) in volumes.iter().enumerate() {
        let item = format!("read volume {}", index + 1);
        reads(&mut bench, volume.export_id, stats, &item);
        stats.print();
    }
    union(&mut bench, &volumes, &seeder.items, stats);
    stats.print();
}

fn drop_caches() {
    let done = std::process::Command::new("sudo")
        .args(["-n", "sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches"])
        .status()
        .must();
    assert!(done.success());
}

/// The claim reads of admission, warm and with an empty page cache.
fn lookups(
    bench: &mut Bench,
    (held, followed): (EntityId, Option<CorrelationId>),
    held_id: EventId,
    stats: &mut Stats,
    label: &str,
) {
    let timeline = subject_exports_timeline();
    let absent_entity = EntityId::new();
    let absent = CorrelationId::from_ulid(Ulid::generate());
    let successor = followed.unwrap_or(absent);
    let metrics = [
        "by_entity_hit_ms",
        "by_entity_miss_ms",
        "successor_hit_ms",
        "successor_miss_ms",
        "request_count_ms",
        "event_by_id_ms",
    ];
    let wanted = [1, 0, usize::from(followed.is_some()), 0, 1_024, 1];
    for cold in [false, true] {
        let item = if cold {
            format!("{label} cold")
        } else {
            label.to_owned()
        };
        for _ in 0..RUNS {
            for (which, metric) in metrics.into_iter().enumerate() {
                if cold {
                    drop_caches();
                }
                let host = &mut bench.host;
                let found = stats.timed(&item, metric, || {
                    host.read_fenced(|reads| match which {
                        0 => reads
                            .export_claim_by_entity(timeline, held)
                            .map(|found| usize::from(found.is_some())),
                        1 => reads
                            .export_claim_by_entity(timeline, absent_entity)
                            .map(|found| usize::from(found.is_some())),
                        2 => reads
                            .export_claim_by_correlation(timeline, successor)
                            .map(|found| usize::from(found.is_some())),
                        3 => reads
                            .export_claim_by_correlation(timeline, absent)
                            .map(|found| usize::from(found.is_some())),
                        4 => reads.export_request_count(timeline, 1_024),
                        _ => reads
                            .event_by_id(timeline, held_id)
                            .map(|found| usize::from(found.is_some())),
                    })
                    .must()
                });
                assert_eq!(found, wanted[which], "{metric}");
            }
        }
    }
}

fn claim_draft(entity: EntityId, kind: &str, correlation: Option<CorrelationId>) -> EventDraft {
    let mut draft = EventDraft::new(
        entity,
        Kind::new(kind),
        CanonicalBytes::from_vec(vec![9; 32 * 1024]),
    );
    draft.correlation_id = correlation;
    draft
}

fn claim_entity(actor: EntityId, key: &str) -> EntityId {
    export_claim_entity_v1(&subject_export_claim_key_v1(PRINCIPAL, actor, key))
}

fn append_cost(bench: &mut Bench, stats: &mut Stats, label: &str) {
    for _ in 0..RUNS {
        let draft = claim_draft(
            EntityId::new(),
            SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1,
            Some(CorrelationId::from_ulid(Ulid::generate())),
        );
        let host = &mut bench.host;
        stats.timed(label, "append_one_claim_ms", || {
            host.command_sender()
                .must()
                .append(subject_exports_timeline(), std::slice::from_ref(&draft))
                .must()
        });
    }
}

/// Item 5: the claim reads with 1,024 series and many follow-on claims.
fn claim_case(stats: &mut Stats) {
    let follow_ons = number("M_CLAIMS", 262_144);
    let mut bench = bench();
    let recorded = export_timeline_recorded(&mut bench.host).must();
    open_subject_exports_timeline(&mut bench.host, recorded).must();
    let series = (0..1_024)
        .map(|index| {
            claim_draft(
                claim_entity(bench.actor, &format!("series-{index}")),
                SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
                None,
            )
        })
        .collect::<Vec<_>>();
    let appended = bench
        .host
        .command_sender()
        .must()
        .append(subject_exports_timeline(), &series)
        .must();
    let held = claim_entity(bench.actor, "series-500");
    let held_id = appended[500].id;
    stats.note(&format!(
        "1024 series claims of 32 KiB, database bytes={}",
        bench.database_bytes()
    ));
    lookups(&mut bench, (held, None), held_id, stats, "follow 0");
    append_cost(&mut bench, stats, "follow 0");
    stats.print();
    let followed = export_successor_correlation_v1(held_id);
    let filling = Instant::now();
    let mut made = RUNS;
    let mut correlation = followed;
    while made < follow_ons {
        let here = 1_024.min(follow_ons - made);
        let mut drafts = Vec::with_capacity(here);
        for _ in 0..here {
            drafts.push(claim_draft(
                EntityId::new(),
                SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1,
                Some(correlation),
            ));
            correlation = CorrelationId::from_ulid(Ulid::generate());
        }
        bench
            .host
            .command_sender()
            .must()
            .append(subject_exports_timeline(), &drafts)
            .must();
        made += here;
    }
    stats.note(&format!(
        "{follow_ons} follow-on claims of 32 KiB, fill_s={:.0} database bytes={}",
        filling.elapsed().as_secs_f64(),
        bench.database_bytes()
    ));
    let label = format!("follow {follow_ons}");
    lookups(&mut bench, (held, Some(followed)), held_id, stats, &label);
    append_cost(&mut bench, stats, &label);
    stats.print();
}

#[test]
#[ignore = "a measurement, run by its own workflow"]
fn measure_series() {
    let processor = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|line| line.split_once(':'))
        .map_or_else(|| "unknown".to_owned(), |(_, name)| name.trim().to_owned());
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get);
    let mut stats = Stats::new();
    stats.note(&format!("processor={processor}, {cpus} logical processors"));
    match variable("M_CASE").as_str() {
        "drop" => drop_case(&mut stats),
        "revisions" => revision_case(&mut stats),
        "pin" => pin_case(&mut stats),
        "full" => full_case(&mut stats),
        "claims" => claim_case(&mut stats),
        other => say(&format!("M|unknown case {other}")),
    }
}

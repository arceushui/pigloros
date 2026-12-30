//! Times the encryption work of the store commands that read or write a
//! person's data, at their record counts and sizes, against the time each may
//! take. A case over its limit fails the run. No store is involved.

use std::error::Error;
use std::hint::black_box;
use std::io::Write;
use std::time::{Duration, Instant};

use pos_core::counterfactual_dependency::encode_row_values_v1;
use pos_core::{EntityId, EventId, PersonRecordSaltV1, Seq, TimelineId};
use pos_crypto::person_event::{
    open_person_column, seal_person_column, PersonColumnV1, PersonEventContextV1, PersonEventV1,
    PersonRowPlaceV1, PersonRowRecordV1, PersonTickOpenerV1, PersonTickSealerV1, PersonTickTableV1,
    PersonTickV1, SealedRowKeyColumnV1, SealedRowKeyV1, SEALED_PERSON_COLUMN_BYTES,
};
use pos_crypto::person_record::PersonKeyV1;
use pos_crypto::resident::keys::ResidentKeyV1;
use ulid::Ulid;

type Outcome<T> = Result<T, Box<dyn Error>>;
type Column = [u8; SEALED_PERSON_COLUMN_BYTES];

const RUNS: usize = 5;
const MIB: usize = 1024 * 1024;
const EVENT_TYPE: &str = "world.action.v1";

// The largest Fork of the first launch.
const FORK_TICKS: usize = 1_280;
const FORK_EVENTS: usize = 3_840;
const FORK_NODES: usize = 8_700;
const FORK_EDGES: usize = 2_900_000;
// Its node rows hold one input digest for each edge and a provenance digest,
// and with its Events it reads about 94 MB.
const FORK_NODE_BYTES: usize = FORK_EDGES / FORK_NODES * 32 + 32;
const FORK_EVENT_BYTES: usize = 256;
// About 1 GB of edges.
const FORK_EDGE_BYTES: usize = 345;
// The edges that follow each other in a record are sealed as one row.
const EDGES_PER_BLOCK: usize = 256;

// One command of the final graph check reads at most this much.
const CHECK_ROWS: usize = 8_192;
const CHECK_BYTES: usize = 8 * MIB;
// Sealed commands of edges that the whole check goes through again and again,
// so that 1 GB need not be held.
const CHECK_SAMPLE: usize = 16;

struct Person {
    key: ResidentKeyV1,
    id: EntityId,
    timeline: TimelineId,
}

impl Person {
    fn new() -> Outcome<Self> {
        Ok(Self {
            key: ResidentKeyV1::new([7; 16], [11; 32])?,
            id: EntityId::from_ulid(Ulid::from_bytes([1; 16])),
            timeline: TimelineId::from_ulid(Ulid::from_bytes([2; 16])),
        })
    }

    const fn key(&self) -> PersonKeyV1<'_> {
        PersonKeyV1 {
            key: &self.key,
            person: self.id,
            epoch: 1,
        }
    }

    fn context(&self, number: usize) -> Outcome<PersonEventContextV1<'static>> {
        let seq = u64::try_from(number)? + 1;
        Ok(PersonEventContextV1 {
            timeline: self.timeline,
            seq: Seq::from_u64(seq),
            event_id: EventId::from_ulid(Ulid::from_bytes(u128::from(seq).to_be_bytes())),
            entity: self.id,
            event_type: EVENT_TYPE,
            schema_version: 1,
        })
    }

    const fn tick(&self, tick: u64) -> PersonTickV1 {
        PersonTickV1 {
            timeline: self.timeline,
            generation: 1,
            tick,
        }
    }

    const fn column(&self) -> PersonColumnV1 {
        PersonColumnV1::Node(self.timeline)
    }
}

/// The sealed payloads of one history.
struct History {
    sealed: Vec<Vec<u8>>,
    bytes: usize,
}

fn history(person: &Person, count: usize, bytes: usize) -> Outcome<History> {
    let payload = vec![0xa5; bytes / count + 1];
    let longer = bytes % count;
    let sealed = (0..count)
        .map(|number| {
            let length = bytes / count + usize::from(number < longer);
            let context = person.context(number)?;
            let sealed = PersonEventV1::seal(person.key(), &context, &payload[..length])?;
            Ok(sealed.as_bytes().to_vec())
        })
        .collect::<Outcome<Vec<_>>>()?;
    Ok(History { sealed, bytes })
}

fn open_history(person: &Person, history: &History) -> Outcome<()> {
    for (number, sealed) in history.sealed.iter().enumerate() {
        let context = person.context(number)?;
        black_box(PersonEventV1::from_bytes(sealed)?.open(person.key(), &context)?);
    }
    Ok(())
}

/// The primary key of a node row.
fn node_key(timeline: &str, tick: u64, position: u64) -> Outcome<SealedRowKeyV1> {
    Ok(SealedRowKeyV1::new(&[
        SealedRowKeyColumnV1::Text(timeline),
        SealedRowKeyColumnV1::Integer(1),
        SealedRowKeyColumnV1::Integer(i64::try_from(tick)?),
        SealedRowKeyColumnV1::Integer(0),
        SealedRowKeyColumnV1::Text("world.agent"),
        SealedRowKeyColumnV1::Integer(i64::try_from(position)?),
    ]))
}

/// The primary key of a block of edges.
fn block_key(timeline: &str, tick: u64, block: u64) -> Outcome<SealedRowKeyV1> {
    Ok(SealedRowKeyV1::new(&[
        SealedRowKeyColumnV1::Text(timeline),
        SealedRowKeyColumnV1::Integer(1),
        SealedRowKeyColumnV1::Integer(i64::try_from(tick)?),
        SealedRowKeyColumnV1::Integer(i64::try_from(block)?),
    ]))
}

/// The values of one block of `held` edges.
fn block_values(held: usize, edge_bytes: usize) -> Vec<u8> {
    let edge = vec![0x3c; edge_bytes];
    encode_row_values_v1(&vec![edge.as_slice(); held])
}

/// A node row, or the row of one block of edges.
struct Row {
    tick: u64,
    position: u64,
    /// The node's encrypted digest column; a block has none.
    digest: Option<Column>,
    /// The nodes or edges that the row holds.
    held: usize,
    sealed: Vec<u8>,
}

/// The sealed node or edge rows of a graph, in the order of its Ticks.
struct Rows {
    table: PersonTickTableV1,
    entries: Vec<Row>,
    salts: Vec<PersonRecordSaltV1>,
    bytes: usize,
}

fn digest(number: u64) -> [u8; 32] {
    let mut digest = [0x5a; 32];
    digest[..8].copy_from_slice(&number.to_be_bytes());
    digest
}

/// The sealed rows of `count` nodes or edges of `values` bytes each.
fn rows(
    person: &Person,
    table: PersonTickTableV1,
    count: usize,
    ticks: usize,
    values: usize,
) -> Outcome<Rows> {
    let timeline = person.timeline.to_string();
    let size = match table {
        PersonTickTableV1::Nodes => 1,
        PersonTickTableV1::Edges => EDGES_PER_BLOCK,
    };
    let node = vec![0x3c; values];
    let longer = count % ticks;
    let mut salts = Vec::with_capacity(ticks);
    let mut rows = Vec::with_capacity(count.div_ceil(size) + ticks);
    for tick in 0..ticks {
        let here = count / ticks + usize::from(tick < longer);
        let tick = u64::try_from(tick)?;
        let mut writer = PersonTickSealerV1::new(person.key(), person.tick(tick))?;
        for (position, first) in (0_u64..).zip((0..here).step_by(size)) {
            let held = size.min(here - first);
            let (digest, sealed) = if table == PersonTickTableV1::Nodes {
                let value = digest(u64::try_from(rows.len())?);
                let column = seal_person_column(person.key(), person.column(), &value)?;
                let row_key = node_key(&timeline, tick, position)?;
                let sealed = writer.seal_row(table, &row_key, position, &node)?;
                (Some(column), sealed)
            } else {
                let row_key = block_key(&timeline, tick, position)?;
                let block = block_values(held, values);
                (None, writer.seal_row(table, &row_key, position, &block)?)
            };
            rows.push(Row {
                tick,
                position,
                digest,
                held,
                sealed,
            });
        }
        salts.push(writer.salt());
    }
    Ok(Rows {
        table,
        entries: rows,
        salts,
        bytes: count * values,
    })
}

/// The nodes or edges that `rows` hold.
fn held(rows: &[Row]) -> usize {
    rows.iter().map(|row| row.held).sum()
}

/// The first of `rows` that hold at least `count` nodes or edges, or all.
fn holding(rows: &[Row], count: usize) -> &[Row] {
    let mut left = count;
    let taken = rows
        .iter()
        .take_while(|row| {
            let wanted = left > 0;
            left = left.saturating_sub(row.held);
            wanted
        })
        .count();
    &rows[..taken]
}

/// Opens the rows of one command: one derived key for each Tick, one opening
/// for each row, and the digest column of each node.
fn open_rows(person: &Person, graph: &Rows, rows: &[Row]) -> Outcome<()> {
    let timeline = person.timeline.to_string();
    for record in rows.chunk_by(|one, next| one.tick == next.tick) {
        let Some(first) = record.first() else {
            continue;
        };
        let salt = &graph.salts[usize::try_from(first.tick)?];
        let opener = PersonTickOpenerV1::new(person.key(), person.tick(first.tick), salt)?;
        for row in record {
            let row_key = match graph.table {
                PersonTickTableV1::Nodes => node_key(&timeline, row.tick, row.position)?,
                PersonTickTableV1::Edges => block_key(&timeline, row.tick, row.position)?,
            };
            black_box(opener.open_row(graph.table, &row_key, row.position, &row.sealed)?);
            if let Some(digest) = &row.digest {
                black_box(open_person_column(person.key(), person.column(), digest)?);
            }
        }
    }
    Ok(())
}

/// The records that the commit of one Tick writes.
struct Commit {
    nodes: usize,
    node_bytes: usize,
    edges: usize,
    edge_bytes: usize,
}

const COMMIT_EVENTS: usize = 3;
const COMMIT_EVENT_BYTES: usize = 1_024;
// The CBOR of one 32-byte hash.
const HASH_BYTES: usize = 34;

impl Commit {
    const fn bytes(&self) -> usize {
        COMMIT_EVENTS * (COMMIT_EVENT_BYTES + HASH_BYTES)
            + HASH_BYTES
            + self.nodes * self.node_bytes
            + self.edges * self.edge_bytes
    }

    fn run(&self, person: &Person) -> Outcome<()> {
        let timeline = person.timeline.to_string();
        let payload = [0xa5; COMMIT_EVENT_BYTES];
        let hash = [0x11; HASH_BYTES];
        for number in 0..COMMIT_EVENTS {
            let context = person.context(number)?;
            black_box(PersonEventV1::seal(person.key(), &context, &payload)?);
            let row_key = SealedRowKeyV1::new(&[
                SealedRowKeyColumnV1::Text(&timeline),
                SealedRowKeyColumnV1::Integer(i64::try_from(number)?),
            ]);
            black_box(seal_record(person, "events", &row_key, &hash)?);
        }
        black_box(seal_person_column(
            person.key(),
            person.column(),
            &digest(0),
        )?);
        let head_key = SealedRowKeyV1::new(&[SealedRowKeyColumnV1::Text(&timeline)]);
        let head = "counterfactual_dependency_fold_heads";
        black_box(seal_record(person, head, &head_key, &hash)?);

        let mut sealer = PersonTickSealerV1::new(person.key(), person.tick(1))?;
        let node = vec![0x3c; self.node_bytes];
        for position in 0..u64::try_from(self.nodes)? {
            black_box(seal_person_column(
                person.key(),
                person.column(),
                &digest(position),
            )?);
            let row_key = node_key(&timeline, 1, position)?;
            let table = PersonTickTableV1::Nodes;
            black_box(sealer.seal_row(table, &row_key, position, &node)?);
        }
        let full = block_values(EDGES_PER_BLOCK, self.edge_bytes);
        let rest = block_values(self.edges % EDGES_PER_BLOCK, self.edge_bytes);
        for number in 0..self.edges.div_ceil(EDGES_PER_BLOCK) {
            let block = if number < self.edges / EDGES_PER_BLOCK {
                &full
            } else {
                &rest
            };
            let position = u64::try_from(number)?;
            let row_key = block_key(&timeline, 1, position)?;
            let table = PersonTickTableV1::Edges;
            black_box(sealer.seal_row(table, &row_key, position, block)?);
        }
        Ok(())
    }
}

fn seal_record(
    person: &Person,
    table: &str,
    row_key: &SealedRowKeyV1,
    values: &[u8],
) -> Outcome<PersonRowRecordV1> {
    let place = PersonRowPlaceV1 {
        timeline: person.timeline,
        table,
        row_key,
    };
    Ok(PersonRowRecordV1::seal(person.key(), &place, values)?)
}

/// The final graph check's node and edge rows and how one command takes them.
struct Check {
    nodes: Rows,
    node_command: usize,
    edges: Rows,
}

impl Check {
    fn new(person: &Person, nodes: Rows) -> Outcome<Self> {
        let edges = rows(
            person,
            PersonTickTableV1::Edges,
            CHECK_SAMPLE * CHECK_ROWS,
            CHECK_SAMPLE * CHECK_ROWS / (FORK_EDGES / FORK_TICKS),
            FORK_EDGE_BYTES,
        )?;
        Ok(Self {
            nodes,
            node_command: CHECK_ROWS.min(CHECK_BYTES / FORK_NODE_BYTES),
            edges,
        })
    }

    fn open_node_command(&self, person: &Person) -> Outcome<()> {
        open_rows(
            person,
            &self.nodes,
            &self.nodes.entries[..self.node_command],
        )
    }

    /// The blocks that one command of edges opens.
    fn edge_command(&self) -> &[Row] {
        holding(&self.edges.entries, CHECK_ROWS)
    }

    fn open_edge_command(&self, person: &Person) -> Outcome<()> {
        open_rows(person, &self.edges, self.edge_command())
    }

    fn open_whole(&self, person: &Person) -> Outcome<()> {
        for command in self.nodes.entries.chunks(self.node_command) {
            open_rows(person, &self.nodes, command)?;
        }
        let mut left = FORK_EDGES;
        let mut next = 0;
        while left > 0 {
            let command = holding(&self.edges.entries[next..], left.min(CHECK_ROWS));
            open_rows(person, &self.edges, command)?;
            left = left.saturating_sub(held(command));
            next = (next + command.len()) % self.edges.entries.len();
        }
        Ok(())
    }
}

struct Report {
    out: std::io::Stdout,
    missed: Vec<&'static str>,
}

impl Report {
    fn line(&self, line: &str) -> Outcome<()> {
        writeln!(self.out.lock(), "{line}")?;
        Ok(())
    }

    /// Takes the median of five runs of `work` and writes one row.
    fn case(
        &mut self,
        name: &'static str,
        records: &str,
        bytes: usize,
        limit: Option<Duration>,
        mut work: impl FnMut() -> Outcome<()>,
    ) -> Outcome<()> {
        let mut times = [Duration::ZERO; RUNS];
        for time in &mut times {
            let start = Instant::now();
            work()?;
            *time = start.elapsed();
        }
        times.sort_unstable();
        let median = times[RUNS / 2];
        let (limit, verdict) = match limit {
            Some(limit) if median < limit => (milliseconds(limit), "pass"),
            Some(limit) => {
                self.missed.push(name);
                (milliseconds(limit), "MISS")
            }
            None => ("none".to_owned(), "report"),
        };
        let spread = format!(
            "{} to {}",
            milliseconds(times[0]),
            milliseconds(times[RUNS - 1])
        );
        let median = milliseconds(median);
        self.line(&format!(
            "| {name} | {records} | {bytes} | {median} | {spread} | {limit} | {verdict} |"
        ))
    }
}

fn milliseconds(time: Duration) -> String {
    format!("{:.2} ms", time.as_secs_f64() * 1_000.0)
}

fn processor() -> Outcome<String> {
    let cpus = std::thread::available_parallelism()?;
    let information = std::fs::read_to_string("/proc/cpuinfo")?;
    let name = information
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, name)| name.trim())
        .ok_or("the processor name is unknown")?;
    Ok(format!("{name}, {cpus} logical processors"))
}

fn history_cases(report: &mut Report, person: &Person) -> Outcome<()> {
    let export = history(person, 131_072, 8 * MIB)?;
    report.case(
        "1 Subject export",
        "131072 Events",
        export.bytes,
        Some(Duration::from_millis(500)),
        || open_history(person, &export),
    )?;
    let fold = history(person, 10_000, 8 * MIB)?;
    report.case(
        "2 Replay fold",
        "10000 Events",
        fold.bytes,
        Some(Duration::from_millis(250)),
        || open_history(person, &fold),
    )?;
    let projection = history(person, 20_000, 16 * MIB)?;
    report.case(
        "4 Projection of a Fork with its parent",
        "20000 Events",
        projection.bytes,
        Some(Duration::from_millis(1_250)),
        || open_history(person, &projection),
    )
}

/// Cases 3 and 6 read the same records: all Events and node rows of the Fork.
fn fork_cases(report: &mut Report, person: &Person) -> Outcome<Rows> {
    let events = history(person, FORK_EVENTS, FORK_EVENTS * FORK_EVENT_BYTES)?;
    let nodes = rows(
        person,
        PersonTickTableV1::Nodes,
        FORK_NODES,
        FORK_TICKS,
        FORK_NODE_BYTES,
    )?;
    let records = format!(
        "{FORK_EVENTS} Events, {FORK_NODES} node rows, {} Tick keys",
        nodes.salts.len()
    );
    for (name, limit) in [
        ("3 Preview evidence of the largest Fork", 1_250),
        ("6 One 16-Tick step near the end of that Fork", 500),
    ] {
        report.case(
            name,
            &records,
            events.bytes + nodes.bytes,
            Some(Duration::from_millis(limit)),
            || {
                open_history(person, &events)?;
                open_rows(person, &nodes, &nodes.entries)
            },
        )?;
    }
    Ok(nodes)
}

fn commit_cases(report: &mut Report, person: &Person) -> Outcome<()> {
    let last = Commit {
        nodes: 6,
        node_bytes: 600 * 32 + 32,
        edges: 3_600,
        edge_bytes: 500,
    };
    report.case(
        "5 Commit of the last Tick",
        "3 Events, 1 fold head, 6 node rows, 3600 edges in 15 blocks",
        last.bytes(),
        Some(Duration::from_millis(25)),
        || last.run(person),
    )?;
    let bound = Commit {
        nodes: 64,
        node_bytes: 262_144 / 64 * 32 + 32,
        edges: 262_144,
        edge_bytes: FORK_EDGE_BYTES,
    };
    report.case(
        "A Tick at the contract's edge bound",
        "3 Events, 64 node rows, 262144 edges in 1024 blocks",
        bound.bytes(),
        None,
        || bound.run(person),
    )
}

fn check_cases(report: &mut Report, person: &Person, nodes: Rows) -> Outcome<()> {
    let check = Check::new(person, nodes)?;
    let limit = Some(Duration::from_millis(50));
    report.case(
        "7a Final check, one command of node rows",
        &format!("{} node rows", check.node_command),
        check.node_command * FORK_NODE_BYTES,
        limit,
        || check.open_node_command(person),
    )?;
    let blocks = check.edge_command();
    report.case(
        "7b Final check, one command of edges",
        &format!("{} edges in {} blocks", held(blocks), blocks.len()),
        held(blocks) * FORK_EDGE_BYTES,
        limit,
        || check.open_edge_command(person),
    )?;
    report.case(
        "7c Final check, the whole graph",
        &format!("{FORK_NODES} node rows, {FORK_EDGES} edges in blocks"),
        check.nodes.bytes + FORK_EDGES * FORK_EDGE_BYTES,
        Some(Duration::from_secs(10)),
        || check.open_whole(person),
    )
}

fn other_reports(report: &mut Report, person: &Person) -> Outcome<()> {
    let row_key = SealedRowKeyV1::new(&[SealedRowKeyColumnV1::Integer(1)]);
    let place = PersonRowPlaceV1 {
        timeline: person.timeline,
        table: "events",
        row_key: &row_key,
    };
    let hashes = (0..65_536)
        .map(|_| {
            let sealed = PersonRowRecordV1::seal(person.key(), &place, &[0x11; HASH_BYTES])?;
            Ok(sealed.as_bytes().to_vec())
        })
        .collect::<Outcome<Vec<_>>>()?;
    report.case(
        "A fold that reads the hashes of its bound",
        "65536 row records",
        hashes.len() * HASH_BYTES,
        None,
        || {
            for sealed in &hashes {
                let record = PersonRowRecordV1::from_bytes(sealed)?;
                black_box(record.open(person.key(), &place)?);
            }
            Ok(())
        },
    )?;

    // The rows of a parent's history have no stated count. This takes the most
    // Events its read allows, a node for each and a Tick's bound of edges.
    let events = history(person, 10_000, 64 * MIB)?;
    let nodes = rows(
        person,
        PersonTickTableV1::Nodes,
        10_000,
        1_250,
        26 * 32 + 32,
    )?;
    let edges = rows(
        person,
        PersonTickTableV1::Edges,
        262_144,
        128,
        FORK_EDGE_BYTES,
    )?;
    report.case(
        "A dry run's read of a parent's history",
        "10000 Events, 10000 node rows, 262144 edges in 1024 blocks",
        events.bytes + nodes.bytes + edges.bytes,
        None,
        || {
            open_history(person, &events)?;
            open_rows(person, &nodes, &nodes.entries)?;
            open_rows(person, &edges, &edges.entries)
        },
    )
}

fn main() -> Outcome<()> {
    if cfg!(debug_assertions) {
        return Err("measure a release build".into());
    }
    let mut report = Report {
        out: std::io::stdout(),
        missed: Vec::new(),
    };
    let person = Person::new()?;
    report.line(&format!("Processor: {}", processor()?))?;
    report.line(&format!("Median of {RUNS} runs, release build."))?;
    report.line("")?;
    report.line("| case | records | opened bytes | median | runs | limit | result |")?;
    report.line("|---|---|---|---|---|---|---|")?;
    history_cases(&mut report, &person)?;
    let nodes = fork_cases(&mut report, &person)?;
    commit_cases(&mut report, &person)?;
    check_cases(&mut report, &person, nodes)?;
    other_reports(&mut report, &person)?;
    if report.missed.is_empty() {
        Ok(())
    } else {
        Err(format!("over the limit: {}", report.missed.join(", ")).into())
    }
}

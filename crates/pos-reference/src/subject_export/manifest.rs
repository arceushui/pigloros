//! The `EXM3` manifest of one volume and the rules it keeps on its own.

use std::collections::BTreeSet;

use ciborium::value::Value;
use serde::{Deserialize, Serialize};

use super::{
    decode_canonical, digest_of, encode, fixed, is_ascending, unsigned, Fixed,
    SubjectExportSeriesField as Field,
};

const MEMBER_REF_DOMAIN: &[u8] = b"PiglorOS.GatewayExportMemberRef.v1\0";
pub(super) const MAX_MEMBER_BYTES: u64 = 8 * 1024 * 1024;
const MAX_DATA_MEMBERS: usize = 1_022;
const MAX_BINDINGS: usize = 64;
const MAX_PROFILE_ID_BYTES: usize = 64;
/// The class code of the `EXP1` row; the manifest itself has no row.
pub(super) const RECORDS_CLASS: u64 = 0;
pub(super) const EVENTS_CLASS: u64 = 1;
const REVISIONS_CLASS: u64 = 2;
pub(super) const ENSEMBLE_CLASS: u64 = 6;
/// The classes a request can include.
const INCLUDABLE: [u64; 3] = [EVENTS_CLASS, REVISIONS_CLASS, ENSEMBLE_CLASS];
/// The state code of a member with withheld rows.
pub(super) const REDACTED_VIEWS: u64 = 1;
/// The state code of a member that has no bytes.
const EVIDENCE_MISSING: u64 = 3;
/// The section codes of a position.
const TIMELINE_SECTION: u64 = 1;
const REVISION_SECTION: u64 = 2;
const ROOT_SECTION: u64 = 3;

/// Class code, evaluator row, state code and claim code of one manifest row.
type Evaluated = (u64, [u64; 5], u64, u64);

/// Every row a data member can publish. The evaluator row is the artifact
/// class, data class, transition rule, current claim and artifact state.
const DATA_ROWS: [Evaluated; 10] = [
    // events: readable, withheld rows, frozen, hidden
    (1, [0, 0, 1, 0, 0], 0, 0),
    (1, [0, 0, 1, 0, 1], 1, 1),
    (1, [0, 0, 1, 0, 11], 3, 3),
    (1, [0, 0, 1, 0, 9], 3, 3),
    // revisions: present, erased
    (2, [4, 0, 2, 0, 0], 0, 0),
    (2, [4, 0, 2, 0, 1], 2, 2),
    // ensemble: as events, as a Fork artifact
    (6, [5, 0, 1, 0, 0], 0, 0),
    (6, [5, 0, 1, 0, 1], 1, 1),
    (6, [5, 0, 1, 0, 11], 3, 3),
    (6, [5, 0, 1, 0, 9], 3, 3),
];
const RECORDS_ROW: Evaluated = (RECORDS_CLASS, [4, 4, 0, 0, 0], 0, 0);

/// The class code and ID of a Timeline whose parts are members.
pub(super) type TimelineKey = (u64, [u8; 16]);

/// The `EXM3` array: magic, version, export ID, Principal ID, actor ID,
/// included classes, bindings, series ID, volume, previous export ID, start,
/// next, replay claim and member rows.
#[derive(Deserialize, Serialize)]
struct Wire(
    String,
    u64,
    Fixed<16>,
    Fixed<16>,
    Fixed<16>,
    Vec<u64>,
    Vec<(String, Fixed<32>, u64)>,
    Option<Fixed<16>>,
    u64,
    Option<Fixed<16>>,
    Value,
    Value,
    u64,
    Vec<Row>,
);

/// One `EXM3` row: class, source key, `ref`, state, claim, optionality,
/// digest, byte size, evaluator row and record digest.
#[derive(Deserialize, Serialize)]
pub(super) struct Row(
    pub(super) u64,
    Value,
    pub(super) Fixed<32>,
    pub(super) u64,
    u64,
    u64,
    pub(super) Option<Fixed<32>>,
    pub(super) Option<u64>,
    [u64; 5],
    pub(super) Option<Fixed<32>>,
);

/// The place of a data row: class, revision kind, ID, and the revision or the
/// first local sequence of the part.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Order {
    class: u64,
    kind: u64,
    id: [u8; 16],
    sequence: u64,
}

/// A position inside the parts of one Timeline.
#[derive(Clone, Copy)]
pub(super) struct PartPosition {
    pub(super) timeline: TimelineKey,
    pub(super) first: u64,
    /// The head the series reads to, `None` exactly when `first` is 1.
    pub(super) head: Option<u64>,
}

/// Where a volume starts, or where the next one does.
#[derive(Clone, Copy)]
pub(super) enum Position {
    /// The first volume's start, or the last volume's next.
    Absent,
    Revision,
    Part(PartPosition),
}

impl Position {
    fn parse(value: &Value) -> Option<Self> {
        if value.is_null() {
            return Some(Self::Absent);
        }
        let [section, second, third, fourth] = value.as_array()?.as_slice() else {
            return None;
        };
        match unsigned(section)? {
            TIMELINE_SECTION => Self::part(EVENTS_CLASS, second, third, fourth),
            ROOT_SECTION => Self::part(ENSEMBLE_CLASS, second, third, fourth),
            REVISION_SECTION => revision_key(second, third, fourth).map(|_| Self::Revision),
            _ => None,
        }
    }

    fn part(class: u64, id: &Value, first: &Value, head: &Value) -> Option<Self> {
        let first = unsigned(first).filter(|first| *first != 0)?;
        let head = if head.is_null() {
            None
        } else {
            Some(unsigned(head)?)
        };
        let holds = head.is_some() == (first > 1) && head.is_none_or(|head| first <= head);
        holds.then_some(Self::Part(PartPosition {
            timeline: (class, fixed(id)?),
            first,
            head,
        }))
    }

    /// The position, when it lies past the first row of a Timeline.
    pub(super) const fn continued(self) -> Option<PartPosition> {
        match self {
            Self::Part(part) if part.first > 1 => Some(part),
            _ => None,
        }
    }

    /// Whether it says that `timeline` was not taken at all.
    fn leaves_out(self, timeline: TimelineKey) -> bool {
        matches!(self, Self::Part(part) if part.first == 1 && part.timeline == timeline)
    }
}

/// The manifest of one volume.
pub(super) struct Manifest {
    pub(super) export_id: [u8; 16],
    principal: [u8; 16],
    actor: [u8; 16],
    include: Vec<u64>,
    series_id: Option<[u8; 16]>,
    pub(super) volume: u64,
    previous: Option<[u8; 16]>,
    start: Value,
    next: Value,
    pub(super) start_at: Position,
    pub(super) next_at: Position,
    pub(super) replay_claim: u64,
    pub(super) rows: Vec<Row>,
}

impl Manifest {
    /// Read member 0, when its header, every row and the replay claim agree.
    pub(super) fn read(bytes: &[u8]) -> Option<Self> {
        let Wire(
            magic,
            version,
            export_id,
            principal,
            actor,
            include,
            bindings,
            series_id,
            volume,
            previous,
            start,
            next,
            replay_claim,
            rows,
        ) = decode_canonical::<Wire>(bytes)?;
        let manifest = Self {
            export_id: export_id.0,
            principal: principal.0,
            actor: actor.0,
            include,
            series_id: series_id.map(|id| id.0),
            volume,
            previous: previous.map(|id| id.0),
            start_at: Position::parse(&start)?,
            next_at: Position::parse(&next)?,
            start,
            next,
            replay_claim,
            rows,
        };
        let holds = magic == "EXM3"
            && version == 1
            && bindings_hold(&bindings)
            && manifest.claim_holds()
            && manifest.include_holds()
            && manifest.series_holds()
            && manifest.rows_hold()
            && manifest.parts_hold();
        holds.then_some(manifest)
    }

    /// Whether the series goes on after this volume.
    pub(super) fn has_next(&self) -> bool {
        !self.next.is_null()
    }

    /// Whether this volume is a whole series.
    pub(super) fn is_whole(&self) -> bool {
        self.volume == 1 && !self.has_next()
    }

    /// The series field in which `self`, volume `number` of the series of
    /// `first`, does not follow `previous`.
    pub(super) fn broken_link(&self, first: &Self, previous: &Self) -> Option<Field> {
        let links = [
            (Field::SeriesId, self.series_id == Some(first.export_id)),
            (
                Field::PreviousExportId,
                self.previous == Some(previous.export_id),
            ),
            (Field::Start, self.start == previous.next),
            (Field::Principal, self.principal == first.principal),
            (Field::Actor, self.actor == first.actor),
            (Field::Include, self.include == first.include),
        ];
        links
            .into_iter()
            .find_map(|(field, holds)| (!holds).then_some(field))
    }

    /// The rows of the parts of one Timeline.
    pub(super) fn parts_of(&self, timeline: TimelineKey) -> Vec<&Row> {
        self.rows
            .iter()
            .filter(|row| row.timeline() == Some(timeline))
            .collect()
    }

    /// The Timelines this volume lists parts of.
    pub(super) fn timelines(&self) -> BTreeSet<TimelineKey> {
        self.rows.iter().filter_map(Row::timeline).collect()
    }

    fn claim_holds(&self) -> bool {
        let weakest = self.rows.iter().map(|row| row.4).max().unwrap_or(0);
        self.replay_claim == weakest
    }

    fn include_holds(&self) -> bool {
        !self.include.is_empty()
            && self.include.iter().all(|class| INCLUDABLE.contains(class))
            && is_ascending(&self.include)
    }

    /// The first volume names itself and has no predecessor; a later one has
    /// a predecessor and a start.
    fn series_holds(&self) -> bool {
        let follows = self.volume > 1;
        let named = self
            .series_id
            .is_some_and(|series| follows || series == self.export_id);
        self.volume != 0
            && named
            && self.previous.is_some() == follows
            && self.start.is_null() != follows
    }

    fn rows_hold(&self) -> bool {
        let sealed = self.rows.last().is_some_and(|row| row.0 == RECORDS_CLASS);
        let data_rows = self.rows.iter().filter(|row| row.0 != RECORDS_CLASS);
        let keys: Option<Vec<_>> = data_rows.map(Row::order).collect();
        let roots: BTreeSet<_> = self
            .timelines()
            .into_iter()
            .filter(|(class, _)| *class == ENSEMBLE_CLASS)
            .collect();
        keys.is_some_and(|keys| is_ascending(&keys) && keys.len() <= MAX_DATA_MEMBERS)
            && roots.len() <= 1
            && self.rows.iter().enumerate().all(|(position, row)| {
                let last = position + 1 == self.rows.len();
                // The `EXP1` member exists only in an export of Events.
                let class = if row.0 == RECORDS_CLASS {
                    EVENTS_CLASS
                } else {
                    row.0
                };
                row.is_consistent(&self.export_id, last)
                    && self.include.contains(&class)
                    && (row.9.is_none() || sealed)
            })
    }

    /// Whether the parts of every listed Timeline start where the volume says,
    /// and only a Timeline wholly in the volume has a record.
    fn parts_hold(&self) -> bool {
        self.timelines()
            .into_iter()
            .all(|timeline| self.timeline_holds(timeline))
    }

    fn timeline_holds(&self, timeline: TimelineKey) -> bool {
        let parts = self.parts_of(timeline);
        let named = |position: Position| {
            position
                .continued()
                .filter(|part| part.timeline == timeline)
        };
        let (from, to) = (named(self.start_at), named(self.next_at));
        let firsts: Vec<u64> = parts.iter().filter_map(|row| row.first()).collect();
        let starts = firsts.first() == Some(&from.map_or(1, |part| part.first));
        let last = firsts.last();
        let ends = to.is_none_or(|part| last.is_some_and(|first| *first < part.first));
        let record = parts.first().and_then(|row| row.9.as_ref());
        let recorded = parts
            .iter()
            .all(|row| digest_in(row.9.as_ref()) == digest_in(record));
        let whole = record.is_none()
            || from.is_none() && to.is_none() && parts.iter().all(|row| row.6.is_some());
        starts && ends && recorded && whole && !self.next_at.leaves_out(timeline)
    }
}

impl Row {
    fn is_consistent(&self, export_id: &[u8; 16], last: bool) -> bool {
        let Self(class, source_key, reference, state, claim, optionality, ..) = self;
        let Self(.., digest, byte_size, evaluator, record_digest) = self;
        let evaluated = (*class, *evaluator, *state, *claim);
        let known = if *class == RECORDS_CLASS {
            let key = Value::Array(vec![
                Value::Bytes(export_id.to_vec()),
                Value::Integer(1_u8.into()),
            ]);
            last && *source_key == key && evaluated == RECORDS_ROW
        } else {
            DATA_ROWS.contains(&evaluated)
        };
        let has_bytes = *state != EVIDENCE_MISSING;
        known
            && reference.0 == digest_of(MEMBER_REF_DOMAIN, &encode(&(class, source_key)))
            && *optionality == 0
            && digest.is_some() == has_bytes
            && byte_size.is_some() == has_bytes
            && byte_size.is_none_or(|size| size <= MAX_MEMBER_BYTES)
            && (record_digest.is_none() || *class == EVENTS_CLASS && has_bytes)
    }

    /// The Timeline and first local sequence of the source key of a part.
    fn part(&self) -> Option<([u8; 16], u64)> {
        match (self.0, self.1.as_array()?.as_slice()) {
            (EVENTS_CLASS | ENSEMBLE_CLASS, [id, first]) => Some((
                fixed(id)?,
                unsigned(first).filter(|first| *first != 0)?,
            )),
            _ => None,
        }
    }

    /// The Timeline of a part.
    pub(super) fn timeline(&self) -> Option<TimelineKey> {
        self.part().map(|(id, _)| (self.0, id))
    }

    /// The local sequence of the first row of a part.
    pub(super) fn first(&self) -> Option<u64> {
        self.part().map(|(_, first)| first)
    }

    /// The place of a data row, `None` when the source key has not the shape
    /// of its class.
    fn order(&self) -> Option<Order> {
        let class = self.0;
        let part = self.part().map(|(id, sequence)| Order {
            class,
            kind: 0,
            id,
            sequence,
        });
        part.or_else(|| match (class, self.1.as_array()?.as_slice()) {
            (REVISIONS_CLASS, [kind, id, revision]) => {
                revision_key(kind, id, revision).map(|(kind, id, sequence)| Order {
                    class,
                    kind,
                    id,
                    sequence,
                })
            }
            _ => None,
        })
    }
}

fn digest_in(digest: Option<&Fixed<32>>) -> Option<[u8; 32]> {
    digest.map(|digest| digest.0)
}

/// The kind, ID and number of a revision.
fn revision_key(kind: &Value, id: &Value, revision: &Value) -> Option<(u64, [u8; 16], u64)> {
    let kind = unsigned(kind).filter(|kind| matches!(kind, 1 | 2))?;
    let revision = unsigned(revision).filter(|revision| *revision != 0)?;
    Some((kind, fixed(id)?, revision))
}

fn bindings_hold(bindings: &[(String, Fixed<32>, u64)]) -> bool {
    bindings.len() <= MAX_BINDINGS
        && bindings.first().is_none_or(|binding| binding.2 != 0)
        && bindings.windows(2).all(|pair| pair[0].2 < pair[1].2)
        && bindings.iter().all(|binding| is_profile_id(&binding.0))
}

/// Whether `text` is a mode profile ID: lower-case letters, digits, hyphens.
fn is_profile_id(text: &str) -> bool {
    (1..=MAX_PROFILE_ID_BYTES).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

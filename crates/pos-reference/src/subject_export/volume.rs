//! One saved volume: its signed manifest, its member files and the parts of
//! its Timelines.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;

use ciborium::value::Value;

use super::manifest::{
    Manifest, PartPosition, Row, TimelineKey, ENSEMBLE_CLASS, EVENTS_CLASS, MAX_MEMBER_BYTES,
    RECORDS_CLASS,
};
use super::{
    check_signature, decode_canonical, digest_of, fixed, saved_file, unsigned,
    SubjectExportCheckError, TrustedExportKey,
};

const MEMBER_DOMAIN: &[u8] = b"PiglorOS.GatewayExportMember.v1\0";
const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
/// The tags of a part row.
const KEPT_ROW: u64 = 0;
const WITHHELD_ROW: u64 = 1;
const DISCLOSED_ROW: u64 = 2;

/// What every part of a Timeline says alike.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Header {
    owner: Option<[u8; 16]>,
    /// The parent Timeline and the Fork point, or `None` for a root.
    pub(super) parent: Option<([u8; 16], u64)>,
    pub(super) local_head: u64,
}

/// One saved part.
struct Part {
    header: Header,
    first: u64,
    /// The local sequence after its last row.
    end: u64,
    first_withheld: Option<u64>,
}

/// What the saved parts of one Timeline show.
#[derive(Default)]
pub(super) struct Timeline {
    pub(super) header: Option<Header>,
    /// The first and past-the-end local sequence of each saved part.
    ranges: Vec<(u64, u64)>,
    first_withheld: Option<u64>,
}

impl Timeline {
    /// Take the header of one more part; `false` when it differs.
    fn agrees(&mut self, header: Header) -> bool {
        *self.header.get_or_insert(header) == header
    }

    /// Add what `other`, the same Timeline in a later volume, shows.
    pub(super) fn join(&mut self, other: &Self) -> bool {
        self.ranges.extend_from_slice(&other.ranges);
        self.first_withheld = earliest(self.first_withheld, other.first_withheld);
        other.header.is_none_or(|header| self.agrees(header))
    }

    /// Whether a row withheld here is inherited up to `inherited_to` through
    /// a Timeline whose own rows start after `offset`.
    pub(super) fn withholds(&self, offset: u64, inherited_to: u64) -> bool {
        self.first_withheld
            .is_some_and(|local_seq| offset.saturating_add(local_seq) <= inherited_to)
    }

    /// Whether the saved rows hold every local sequence from 1 to `rows`.
    pub(super) fn covers(&self, rows: u64) -> bool {
        let next = self.ranges.iter().fold(
            1,
            |next, &(first, end)| {
                if first <= next {
                    next.max(end)
                } else {
                    next
                }
            },
        );
        next > rows
    }
}

/// The Timelines one or more volumes list.
pub(super) type Timelines = BTreeMap<TimelineKey, Timeline>;

/// One volume whose signature and saved members passed every check that needs
/// no other volume, but for the Replay records.
pub(super) struct Volume {
    pub(super) manifest: Manifest,
    pub(super) timelines: Timelines,
    /// The bytes of the `EXP1` member, when saved.
    pub(super) records: Option<Vec<u8>>,
    pub(super) without_bytes: Vec<u64>,
    pub(super) not_saved: Vec<u64>,
}

impl Volume {
    pub(super) fn read(
        directory: &Path,
        trusted: &[TrustedExportKey],
    ) -> Result<Self, SubjectExportCheckError> {
        let signature = saved_file(&directory.join("signature.json"), MAX_SIGNATURE_BYTES)
            .map_err(|_| SubjectExportCheckError::SignatureFile)?
            .ok_or(SubjectExportCheckError::SignatureMissing)?;
        let members = directory.join("members");
        let manifest_bytes = saved_file(&members.join("0.cbor"), MAX_MANIFEST_BYTES)
            .ok()
            .flatten()
            .ok_or(SubjectExportCheckError::MemberUnreadable(0))?;
        check_signature(&signature, &manifest_bytes, trusted)?;
        let manifest = Manifest::read(&manifest_bytes).ok_or(SubjectExportCheckError::Manifest)?;
        Self::load(&members, manifest)
    }

    /// Check every member file against the manifest.
    fn load(members: &Path, manifest: Manifest) -> Result<Self, SubjectExportCheckError> {
        let mut volume = Self {
            timelines: manifest
                .timelines()
                .into_iter()
                .map(|timeline| (timeline, Timeline::default()))
                .collect(),
            manifest,
            records: None,
            without_bytes: Vec::new(),
            not_saved: Vec::new(),
        };
        let mut listed = BTreeSet::from([OsString::from("0.cbor")]);
        for ((position, row), index) in volume.manifest.rows.iter().enumerate().zip(1_u64..) {
            let Some((digest, byte_size)) = row.6.as_ref().zip(row.7) else {
                volume.without_bytes.push(index);
                continue;
            };
            let name = format!("{index}.cbor");
            let saved = saved_file(&members.join(&name), MAX_MEMBER_BYTES)
                .map_err(|_| SubjectExportCheckError::MemberUnreadable(index))?;
            listed.insert(OsString::from(name));
            let Some(bytes) = saved else {
                volume.not_saved.push(index);
                continue;
            };
            let matches = u64::try_from(bytes.len()) == Ok(byte_size)
                && digest.0 == digest_of(MEMBER_DOMAIN, &bytes);
            if !matches {
                return Err(SubjectExportCheckError::MemberMismatch(index));
            }
            if row.0 == RECORDS_CLASS {
                volume.records = Some(bytes);
            } else if let Some((key, first)) = row.timeline().zip(row.first()) {
                let timeline = volume.timelines.entry(key).or_default();
                let following = volume.manifest.rows.get(position + 1);
                read_part(&bytes, key, first)
                    .filter(|part| add_part(&volume.manifest, following, key, timeline, part))
                    .ok_or(SubjectExportCheckError::TimelinePart(index))?;
            }
        }
        if holds_unlisted_file(members, &listed) {
            return Err(SubjectExportCheckError::UnexpectedFile);
        }
        Ok(volume)
    }
}

/// Add a saved part to its Timeline; `false` when it does not fit the other
/// parts and positions.
fn add_part(
    manifest: &Manifest,
    following: Option<&Row>,
    key: TimelineKey,
    timeline: &mut Timeline,
    part: &Part,
) -> bool {
    let head = part.header.local_head;
    timeline.ranges.push((part.first, part.end));
    timeline.first_withheld = earliest(timeline.first_withheld, part.first_withheld);
    boundary(manifest, key, following, head) == Some(part.end)
        && heads_agree(manifest, key, head)
        && timeline.agrees(part.header)
}

/// The local sequence after the last row of a part of `key`: the next part's
/// first, in this volume or the next one, else the head.
fn boundary(
    manifest: &Manifest,
    key: TimelineKey,
    following: Option<&Row>,
    local_head: u64,
) -> Option<u64> {
    let here = following
        .filter(|row| row.timeline() == Some(key))
        .and_then(Row::first);
    let later = named(manifest.next_at.continued(), key).map(|part| part.first);
    here.or(later).or_else(|| local_head.checked_add(1))
}

/// Whether the positions that name `key` name its head.
fn heads_agree(manifest: &Manifest, key: TimelineKey, local_head: u64) -> bool {
    [manifest.start_at, manifest.next_at]
        .into_iter()
        .filter_map(|position| named(position.continued(), key))
        .all(|part| part.head == Some(local_head))
}

fn named(position: Option<PartPosition>, key: TimelineKey) -> Option<PartPosition> {
    position.filter(|part| part.timeline == key)
}

fn earliest(first: Option<u64>, second: Option<u64>) -> Option<u64> {
    first.into_iter().chain(second).min()
}

/// The `EXE3` or `EXC2` part of the Timeline `key` whose rows run from `first`
/// without gap or overlap.
fn read_part(bytes: &[u8], key: TimelineKey, first: u64) -> Option<Part> {
    let value = decode_canonical::<Value>(bytes)?;
    let [magic, version, id, owner, parent, fork_seq, head, stated_first, rows] =
        value.as_array()?.as_slice()
    else {
        return None;
    };
    let expected = if key.0 == EVENTS_CLASS {
        "EXE3"
    } else {
        "EXC2"
    };
    let parent = match (parent.is_null(), fork_seq.is_null()) {
        (true, true) => None,
        (false, false) => Some((fixed(parent)?, unsigned(fork_seq)?)),
        _ => return None,
    };
    let owner = if owner.is_null() {
        None
    } else {
        Some(fixed(owner)?)
    };
    let local_head = unsigned(head)?;
    let rows = rows.as_array()?;
    let named = magic.as_text() == Some(expected)
        && unsigned(version) == Some(1)
        && fixed(id) == Some(key.1)
        && unsigned(stated_first) == Some(first)
        && (!rows.is_empty() || local_head == 0);
    let mut end = first;
    let mut first_withheld = None;
    for row in rows {
        let (local_seq, withheld) = read_row(key.0, row)?;
        if local_seq != end {
            return None;
        }
        first_withheld = first_withheld.or_else(|| withheld.then_some(local_seq));
        end = end.checked_add(1)?;
    }
    named.then_some(Part {
        header: Header {
            owner,
            parent,
            local_head,
        },
        first,
        end,
        first_withheld,
    })
}

/// The local sequence a row carries, and whether it is withheld.
fn read_row(class: u64, row: &Value) -> Option<(u64, bool)> {
    let fields = row.as_array()?;
    let tag = unsigned(fields.first()?)?;
    let at = match (class, tag) {
        (EVENTS_CLASS, KEPT_ROW) => 6,
        (ENSEMBLE_CLASS, DISCLOSED_ROW) => 5,
        (_, WITHHELD_ROW) => 1,
        _ => return None,
    };
    Some((unsigned(fields.get(at)?)?, tag == WITHHELD_ROW))
}

/// Whether `members` holds anything but the `listed` files, or cannot be listed.
fn holds_unlisted_file(members: &Path, listed: &BTreeSet<OsString>) -> bool {
    let all_listed = fs::read_dir(members)
        .is_ok_and(|mut entries| entries.all(|entry| is_listed(entry, listed)));
    !all_listed
}

fn is_listed(entry: io::Result<fs::DirEntry>, listed: &BTreeSet<OsString>) -> bool {
    entry.is_ok_and(|entry| listed.contains(&entry.file_name()))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::Timeline;

    /// Saved rows that stop one short of a count do not cover it.
    #[test]
    fn saved_ranges_cover_no_row_past_their_end() {
        let timeline = Timeline {
            ranges: vec![(1, 3)],
            ..Timeline::default()
        };
        assert!(timeline.covers(2));
        assert!(!timeline.covers(3));
    }
}

//! The per-profile CHS1 conformance history: a hash-linked log stored as linked segments.
//!
//! A CHS1 record is one segment, the exact deterministic-CBOR array
//!
//! ```text
//! [ "CHS1", 1, profile_digest, previous_segment_digest / null, first_index,
//!   [[previous_digest, record_kind, record_digest], ...], record_digest ]
//! ```
//!
//! A segment holds 1 to 4,096 entries and `first_index` is a multiple of 4,096. The first
//! segment has `first_index` 0 and no previous segment; every later one names the record digest
//! of a full segment whose `first_index` is 4,096 lower. The logical history is the entries of
//! the chain, oldest first. Its first entry links to the CPF1 profile digest and every later
//! entry to the entry digest of the entry before it, also across segments, so a broken,
//! reordered or rewritten link is refused. A valid CPF1 always decodes as Draft: the lifecycle
//! lives only here, replayed from the governance records the entries name.

use crate::{
    ConformanceArtifactKindV1, ConformanceConflictResolutionV1, ConformanceConflictV1,
    ConformanceCorrectionV1, ConformanceGovernanceErrorV1 as Error,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceImpactAnalysisV1, ConformancePromotionV1,
    ConformanceRetentionV1, ConformanceWaiverV1, ConformanceWithdrawalV1, GovernanceEncoder,
    GovernanceRecordV1, GovernanceSegmentV1, ProfileLifecycleV1, GOVERNANCE_SEGMENT_ENTRIES,
};
use ciborium::value::Value;
use std::borrow::Cow;

/// Magic of the CHS1 conformance history record.
pub const CONFORMANCE_HISTORY_MAGIC_V1: &str = "CHS1";
const ENTRY_DOMAIN: &[u8] = b"PiglorOS.ConformanceHistoryEntry.v1";
const SNAPSHOT_DOMAIN: &[u8] = b"PiglorOS.ConformanceWaiverConflictSnapshot.v1";
const SEGMENT_SPAN: u64 = GOVERNANCE_SEGMENT_ENTRIES as u64;

/// One link of a CHS1 history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceHistoryEntryV1 {
    /// The profile digest for the first entry, else the entry digest of the entry before it.
    pub previous_digest: [u8; 32],
    pub record_kind: Kind,
    pub record_digest: [u8; 32],
}

impl ConformanceHistoryEntryV1 {
    /// BLAKE3(`PiglorOS.ConformanceHistoryEntry.v1` || 0x00 || canonical
    /// `[previous_digest, record_kind, record_digest]`).
    #[must_use]
    pub fn entry_digest(&self) -> [u8; 32] {
        let mut encoder = GovernanceEncoder::array(3);
        encoder.bytes(&self.previous_digest);
        encoder.uint(self.record_kind.wire_code());
        encoder.bytes(&self.record_digest);
        crate::domain_digest(ENTRY_DOMAIN, &encoder.out)
    }
}

/// The logical conformance history of one profile: every entry of its segment chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceHistoryV1 {
    pub profile_digest: [u8; 32],
    pub entries: Vec<ConformanceHistoryEntryV1>,
}

/// One CHS1 record: a run of at most 4,096 consecutive entries of a history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceHistorySegmentV1 {
    pub profile_digest: [u8; 32],
    /// The record digest of the segment before this one; `None` for the first segment.
    pub previous_segment_digest: Option<[u8; 32]>,
    /// The position of the first entry in the logical history.
    pub first_index: u64,
    pub entries: Vec<ConformanceHistoryEntryV1>,
    pub record_digest: [u8; 32],
}

/// The state a valid history replays to: its lifecycle and the waivers and conflicts it holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceHistoryStateV1 {
    lifecycle: ProfileLifecycleV1,
    waivers: Vec<ConformanceWaiverV1>,
    conflicts: Vec<ConformanceConflictV1>,
}

impl ConformanceHistoryV1 {
    /// The empty history of a profile: a Draft profile with no record.
    #[must_use]
    pub const fn new(profile_digest: [u8; 32]) -> Self {
        Self {
            profile_digest,
            entries: Vec::new(),
        }
    }

    /// The history of the chain ending in `newest`. `load` returns the stored bytes of the
    /// segment with a record digest; every earlier segment is read through it.
    ///
    /// # Errors
    /// Returns the error of `load`, the decode or validation error of a segment,
    /// `RecordDigestMismatch` for bytes of another segment, or the refusal of a segment that
    /// does not join the one after it.
    pub fn from_newest_segment<E: From<Error>>(
        newest: ConformanceHistorySegmentV1,
        mut load: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<Self, E> {
        newest.validate()?;
        let profile_digest = newest.profile_digest;
        let chain = crate::governance_segment_chain(newest, &mut load)?;
        Ok(Self {
            profile_digest,
            entries: chain
                .into_iter()
                .rev()
                .flat_map(|segment| segment.entries)
                .collect(),
        })
    }

    /// The segments that store this history, oldest first; an empty history has none. An
    /// appended entry changes only the last one, or adds one after a full last segment.
    ///
    /// # Errors
    /// Returns the validation error when the history is invalid.
    pub fn segments(&self) -> Result<Vec<ConformanceHistorySegmentV1>, Error> {
        self.validate()?;
        let mut segments: Vec<ConformanceHistorySegmentV1> = Vec::new();
        let starts = (0_u64..).step_by(GOVERNANCE_SEGMENT_ENTRIES);
        for (first_index, entries) in starts.zip(self.entries.chunks(GOVERNANCE_SEGMENT_ENTRIES)) {
            let mut segment = ConformanceHistorySegmentV1 {
                profile_digest: self.profile_digest,
                previous_segment_digest: segments.last().map(|previous| previous.record_digest),
                first_index,
                entries: entries.to_vec(),
                record_digest: [0; 32],
            };
            segment.record_digest = segment.computed_record_digest();
            segments.push(segment);
        }
        Ok(segments)
    }

    /// This history with one more entry, naming `record_digest` of `record_kind`, linked to
    /// the head. Nothing already in the history changes, and the new link is the only one
    /// added, so the earlier links are not checked again. An invalid history stays invalid;
    /// whatever reads it as a chain refuses it.
    #[must_use]
    pub fn append(mut self, record_kind: Kind, record_digest: [u8; 32]) -> Self {
        let previous_digest = self.head_digest();
        self.entries.push(ConformanceHistoryEntryV1 {
            previous_digest,
            record_kind,
            record_digest,
        });
        self
    }

    /// The last entry digest, or the profile digest of an empty history.
    #[must_use]
    pub fn head_digest(&self) -> [u8; 32] {
        self.entries
            .last()
            .map_or(self.profile_digest, ConformanceHistoryEntryV1::entry_digest)
    }

    /// Validate every link.
    ///
    /// # Errors
    /// Returns `BrokenHistoryLink`.
    pub fn validate(&self) -> Result<(), Error> {
        check_links(self.profile_digest, &self.entries)
    }

    /// Refuse a history that does not extend the caller-pinned head: the profile digest or
    /// the digest of an entry the host already accepted. Each entry digest commits every
    /// entry before it, so a history holding the pinned head keeps the pinned history as an
    /// exact prefix.
    ///
    /// # Errors
    /// Returns the validation error, or `HistoryNotAppendOnly`.
    pub fn extends(&self, pinned_head: &[u8; 32]) -> Result<(), Error> {
        self.validate().and_then(|()| {
            if self.profile_digest == *pinned_head
                || self
                    .entries
                    .iter()
                    .any(|entry| entry.entry_digest() == *pinned_head)
            {
                Ok(())
            } else {
                Err(Error::HistoryNotAppendOnly)
            }
        })
    }

    /// Replay the history over the exact bytes of the record each entry names, in entry order.
    ///
    /// Each record is decoded with its kind's strict decoder and must have the entry's record
    /// digest; a CWV1, CCF1 or CPR1 must name this profile. A CPR1 moves the lifecycle from its
    /// `from_lifecycle`, which must be the current one; a CRT1 of kind `ConformanceProfile`
    /// must name this profile and retires a Candidate or Stable profile.
    ///
    /// # Errors
    /// Returns the validation error, a record decode error, `HistoryRecordMismatch`,
    /// `ProfileMismatch` or `InvalidLifecycleTransition`.
    pub fn replay(&self, records: &[&[u8]]) -> Result<ConformanceHistoryStateV1, Error> {
        self.validate()?;
        if records.len() != self.entries.len() {
            return Err(Error::HistoryRecordMismatch);
        }
        let mut state = ConformanceHistoryStateV1 {
            lifecycle: ProfileLifecycleV1::Draft,
            waivers: Vec::new(),
            conflicts: Vec::new(),
        };
        for (entry, bytes) in self.entries.iter().zip(records) {
            let (record_digest, profile_digest) = state.apply(entry.record_kind, bytes)?;
            if record_digest != entry.record_digest {
                return Err(Error::HistoryRecordMismatch);
            }
            if profile_digest.is_some_and(|digest| digest != self.profile_digest) {
                return Err(Error::ProfileMismatch);
            }
        }
        Ok(state)
    }
}

impl ConformanceHistoryStateV1 {
    /// The replayed lifecycle.
    #[must_use]
    pub const fn lifecycle(&self) -> ProfileLifecycleV1 {
        self.lifecycle
    }

    /// The CWV1 waivers of the history, in entry order.
    #[must_use]
    pub fn waivers(&self) -> &[ConformanceWaiverV1] {
        &self.waivers
    }

    /// The CCF1 conflicts of the history, in entry order.
    #[must_use]
    pub fn conflicts(&self) -> &[ConformanceConflictV1] {
        &self.conflicts
    }

    /// Whether the history holds an Open CCF1 conflict.
    #[must_use]
    pub fn has_open_conflict(&self) -> bool {
        self.conflicts
            .iter()
            .any(|conflict| conflict.resolution == ConformanceConflictResolutionV1::Open)
    }

    /// BLAKE3(`PiglorOS.ConformanceWaiverConflictSnapshot.v1` || 0x00 || canonical
    /// `[[CWV1 record digests ascending], [CCF1 record digests ascending]]`): the CPR1
    /// `waiver_conflict_snapshot_digest` of exactly the waivers and conflicts of the history.
    ///
    /// The same record digest may appear more than once: the history deliberately allows a
    /// record to be appended again, and the snapshot keeps every occurrence in sorted order.
    #[must_use]
    pub fn waiver_conflict_snapshot_digest(&self) -> [u8; 32] {
        let ascending = |mut digests: Vec<[u8; 32]>| {
            digests.sort_unstable();
            digests
        };
        let mut encoder = GovernanceEncoder::array(2);
        encoder.digests(&ascending(
            self.waivers
                .iter()
                .map(|waiver| waiver.record_digest)
                .collect(),
        ));
        encoder.digests(&ascending(
            self.conflicts
                .iter()
                .map(|conflict| conflict.record_digest)
                .collect(),
        ));
        crate::domain_digest(SNAPSHOT_DOMAIN, &encoder.out)
    }

    /// Decode one record of `kind`, apply its lifecycle effect and keep its waiver or
    /// conflict; returns its record digest and the profile digest it names, if any.
    fn apply(&mut self, kind: Kind, bytes: &[u8]) -> Result<([u8; 32], Option<[u8; 32]>), Error> {
        match kind {
            Kind::Waiver => ConformanceWaiverV1::from_canonical_cbor(bytes).map(|waiver| {
                let named = (waiver.record_digest, Some(waiver.profile_digest));
                self.waivers.push(waiver);
                named
            }),
            Kind::Conflict => ConformanceConflictV1::from_canonical_cbor(bytes).map(|conflict| {
                let named = (conflict.record_digest, Some(conflict.profile_digest));
                self.conflicts.push(conflict);
                named
            }),
            Kind::Correction => ConformanceCorrectionV1::from_canonical_cbor(bytes)
                .map(|record| (record.record_digest, None)),
            Kind::ImpactAnalysis => ConformanceImpactAnalysisV1::from_canonical_cbor(bytes)
                .map(|record| (record.record_digest, None)),
            Kind::Withdrawal => ConformanceWithdrawalV1::from_canonical_cbor(bytes)
                .map(|record| (record.record_digest, None)),
            Kind::Retention => {
                let record = ConformanceRetentionV1::from_canonical_cbor(bytes)?;
                if record.retired_artifact_kind != ConformanceArtifactKindV1::ConformanceProfile {
                    return Ok((record.record_digest, None));
                }
                self.lifecycle = match self.lifecycle {
                    ProfileLifecycleV1::Candidate | ProfileLifecycleV1::Stable => {
                        ProfileLifecycleV1::Retired
                    }
                    _ => return Err(Error::InvalidLifecycleTransition),
                };
                Ok((record.record_digest, Some(record.retired_artifact_digest)))
            }
            Kind::Promotion => {
                let record = ConformancePromotionV1::from_canonical_cbor(bytes)?;
                if record.from_lifecycle != self.lifecycle {
                    return Err(Error::InvalidLifecycleTransition);
                }
                self.lifecycle = record.to_lifecycle;
                Ok((record.record_digest, Some(record.profile_digest)))
            }
        }
    }
}

impl ConformanceHistorySegmentV1 {
    /// The record digest recomputed over every field before it.
    #[must_use]
    pub fn computed_record_digest(&self) -> [u8; 32] {
        crate::governance_record_digest(self)
    }

    /// Validate the bounds, the links inside the segment and the record digest.
    ///
    /// # Errors
    /// Returns the closed error of the first violation.
    pub fn validate(&self) -> Result<(), Error> {
        crate::governance_validate(self)
    }

    /// Encode the segment as its canonical CHS1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the segment is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, Error> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CHS1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, Error> {
        crate::governance_decode(bytes)
    }

    /// Refuse a newest segment whose history does not keep the history ending in `old` as an
    /// exact prefix. Only the segments after `old.first_index` are read through `load`.
    ///
    /// # Errors
    /// Returns the validation error of either segment, an error of reading the chain as for
    /// [`ConformanceHistoryV1::from_newest_segment`], or `HistoryNotAppendOnly`.
    pub fn extends<E: From<Error>>(
        &self,
        old: &Self,
        mut load: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<(), E> {
        self.validate()?;
        old.validate()?;
        if self.profile_digest != old.profile_digest {
            return Err(Error::HistoryNotAppendOnly.into());
        }
        let mut current = Cow::Borrowed(self);
        while let Some(digest) = current
            .previous_segment_digest
            .filter(|_| current.first_index > old.first_index)
        {
            let previous = crate::governance_linked_segment(current.as_ref(), &digest, &mut load)?;
            current = Cow::Owned(previous);
        }
        let at_old_head = old
            .entries
            .len()
            .checked_sub(1)
            .and_then(|index| current.entries.get(index));
        if current.first_index == old.first_index
            && current.previous_segment_digest == old.previous_segment_digest
            && at_old_head.map(ConformanceHistoryEntryV1::entry_digest)
                == old
                    .entries
                    .last()
                    .map(ConformanceHistoryEntryV1::entry_digest)
        {
            Ok(())
        } else {
            Err(Error::HistoryNotAppendOnly.into())
        }
    }
}

impl GovernanceRecordV1 for ConformanceHistorySegmentV1 {
    const MAGIC: &'static str = CONFORMANCE_HISTORY_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformanceHistory.v1";
    const BODY_FIELDS: u64 = 4;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.bytes(&self.profile_digest);
        encoder.optional(self.previous_segment_digest, |item, digest| {
            item.bytes(&digest);
        });
        encoder.uint(self.first_index);
        encoder.open_array(self.entries.len());
        for entry in &self.entries {
            encoder.open_array(3);
            encoder.bytes(&entry.previous_digest);
            encoder.uint(entry.record_kind.wire_code());
            encoder.bytes(&entry.record_digest);
        }
    }

    fn decode_body(body: Vec<Value>, record_digest: [u8; 32]) -> Result<Self, Error> {
        let [profile, previous, first_index, entries] = crate::governance_fields::<4>(body)?;
        Ok(Self {
            profile_digest: crate::governance_fixed(profile)?,
            previous_segment_digest: crate::governance_optional(previous, crate::governance_fixed)?,
            first_index: crate::governance_uint(&first_index)?,
            entries: crate::governance_array(entries)?
                .into_iter()
                .map(decode_entry)
                .collect::<Result<_, _>>()?,
            record_digest,
        })
    }

    fn stored_record_digest(&self) -> [u8; 32] {
        self.record_digest
    }

    /// Only the bounds and the links are checked. Duplicate record digests are deliberately
    /// allowed; a replay applies every occurrence, so a repeated CPR1 is still refused as a
    /// lifecycle step.
    fn check(&self) -> Result<(), Error> {
        crate::governance_segment_len(self.entries.len())?;
        if !self.first_index.is_multiple_of(SEGMENT_SPAN) {
            return Err(Error::FieldOutOfBounds);
        }
        if self.previous_segment_digest.is_none() != (self.first_index == 0) {
            return Err(Error::BrokenHistoryLink);
        }
        // A later segment's first link is checked against its previous segment.
        let start = match (self.previous_segment_digest, self.entries.first()) {
            (Some(_), Some(first)) => first.previous_digest,
            _ => self.profile_digest,
        };
        check_links(start, &self.entries)
    }
}

impl GovernanceSegmentV1 for ConformanceHistorySegmentV1 {
    fn linked_digest(&self) -> Option<[u8; 32]> {
        self.previous_segment_digest
    }

    fn check_link(&self, previous: &Self) -> Result<(), Error> {
        if previous.profile_digest != self.profile_digest {
            return Err(Error::ProfileMismatch);
        }
        crate::governance_full_segment(previous.entries.len())?;
        let head = previous
            .entries
            .last()
            .map(ConformanceHistoryEntryV1::entry_digest);
        if previous.first_index.checked_add(SEGMENT_SPAN) == Some(self.first_index)
            && self.entries.first().map(|entry| entry.previous_digest) == head
        {
            Ok(())
        } else {
            Err(Error::BrokenHistoryLink)
        }
    }
}

/// Refuse entries that do not link, one to the next, from `previous`.
fn check_links(mut previous: [u8; 32], entries: &[ConformanceHistoryEntryV1]) -> Result<(), Error> {
    for entry in entries {
        if entry.previous_digest != previous {
            return Err(Error::BrokenHistoryLink);
        }
        previous = entry.entry_digest();
    }
    Ok(())
}

fn decode_entry(value: Value) -> Result<ConformanceHistoryEntryV1, Error> {
    let [previous, kind, record] = crate::governance_fields::<3>(crate::governance_array(value)?)?;
    Ok(ConformanceHistoryEntryV1 {
        previous_digest: crate::governance_fixed(previous)?,
        record_kind: crate::governance_code(&kind, Kind::from_wire_code)?,
        record_digest: crate::governance_fixed(record)?,
    })
}

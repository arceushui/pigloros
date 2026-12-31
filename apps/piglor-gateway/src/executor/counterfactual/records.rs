//! Closed wire records of the counterfactual claim, request content, member
//! result and terminal marker, with the pure digests and worker identities
//! derived from them.
//!
//! Every record is one definite-length CBOR array whose heads are in their
//! shortest form. A decoder reads the fields in order, checks every bound and
//! accepts the payload only when re-encoding the decoded value gives the same
//! bytes, so an unknown, missing, extra or reordered field, a non-shortest
//! head and another magic or version are all refused as corrupt.

use std::collections::{BTreeMap, BTreeSet};

use pos_conformance::counterfactual::{
    claim::CounterfactualClaimV1, plan::FrozenArtifactDescriptorV1,
};
use pos_runtime::community_plugin_host::cbor;
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use ulid::Ulid;

use super::host_inputs::frozen::INTERVENTION_VALUE_SCHEMA_ID;

mod disclosed;

pub use plan_record::{
    replicate_ensemble_id, EnsembleConditionPlanV1, EnsembleMemberPlanV1, EnsemblePlanRecordV1,
    ParentTierV1, ReissueContentModeV1, MAX_PLAN_RECORD_BYTES,
};
pub use result_record::{
    ConditionMeasureV1, ControlCheckV1, DistributionV1, EnsembleResultRecordV1, ExcludedV1,
    MeasureStatusV1, MeasureValueV1, MeasuresOutcomeV1, NonHitV1, PairedV1, PeopleWithheldV1,
    ResultConditionV1, ResultMeasureV1, ResultMemberV1, StatsV1, UnavailableV1,
};

/// The largest payload of a claim, member result or terminal marker record.
pub const MAX_RECORD_BYTES: usize = 1_024;
/// The largest payload of a request content record.
pub const MAX_CONTENT_BYTES: usize = 262_144;

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_HORIZON_TICKS: u64 = 65_535;
const MAX_INTERVENTIONS: u64 = 1_024;
const MAX_ORDINAL: u64 = 1_023;
const MAX_LABEL_BYTES: usize = 128;
const MAX_CODE_BYTES: usize = 64;
const MAX_PROFILE_ID_BYTES: usize = 64;
/// The most members of one Ensemble claim.
pub const MAX_MEMBERS: u8 = 16;
const MODE_PROFILE_NAMESPACE: &str = "gateway-mode-";
const CLOSED_COMPOSITION_CODE: &str = "temporarily-unavailable";
const NULL: u8 = 0xf6;
const FORK_CONTENT_OVERHEAD: usize = 255;
const ENSEMBLE_CONTENT_OVERHEAD: usize = 258;
/// The most measures of one Ensemble request.
pub const MAX_MEASURES: u8 = 16;

const REQUEST_DOMAIN: &[u8] = b"PiglorOS.GatewayCounterfactualRequest.v1\0";
const AUTHORIZATION_DOMAIN: &[u8] = b"PiglorOS.GatewayInterventionValueAuthorization.v1\0";
const PLAN_ID_CONTEXT: &str = "PiglorOS Gateway CounterfactualPlanId v1";
const RESULT_ID_CONTEXT: &str = "PiglorOS Gateway CounterfactualResultId v1";
const FRONTIER_ID_CONTEXT: &str = "PiglorOS Gateway RecomputationFrontierId v1";
const INVALIDATION_ID_CONTEXT: &str = "PiglorOS Gateway SuffixInvalidationId v1";
const FORK_OPERATION_CONTEXT: &str = "PiglorOS Gateway CounterfactualFork v1";
const ADMISSION_PROVENANCE_CONTEXT: &str = "PiglorOS Gateway CounterfactualAdmissionProvenance v1";
const FORK_REQUEST_TAG: u8 = 0x01;
const ENSEMBLE_REQUEST_TAG: u8 = 0x02;

/// Why a record cannot be encoded or decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecordErrorV1 {
    /// The payload is not the canonical encoding of a record inside its bounds.
    #[error("the record is corrupt")]
    Corrupt,
    /// The encoded record is larger than its kind allows.
    #[error("the record is too large")]
    TooLarge,
    /// A field of the value to encode is outside its bound.
    #[error("a record field is outside its bound")]
    OutOfBounds,
}

/// Whether a claim is for one Fork or for an Ensemble.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CounterfactualKindV1 {
    /// One Fork.
    #[default]
    Fork,
    /// Two to sixteen Forks.
    Ensemble,
}

/// The condition of one Ensemble member.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConditionV1 {
    /// An ordinary member.
    #[default]
    Ordinary,
    /// An adversarial member.
    Adversarial,
}

/// The replay claim a request asks for, in its served kebab-case text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RequestedClaimV1 {
    /// `exact`.
    #[default]
    Exact,
    /// `exact-authoritative-with-redacted-views`.
    ExactAuthoritativeWithRedactedViews,
    /// `structural-only`.
    StructuralOnly,
    /// `unverifiable-artifacts-missing`.
    UnverifiableArtifactsMissing,
    /// `incompatible-profile`.
    IncompatibleProfile,
}

/// The terminal state of a member or a claim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemberStateV1 {
    /// The run completed.
    #[default]
    Complete,
    /// The run stopped before it completed.
    Incomplete,
    /// The run failed.
    Failed,
}

/// The replay tier of a member or an Ensemble.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReplayTierV1 {
    /// `strict`.
    #[default]
    Strict,
    /// `recorded`.
    Recorded,
}

/// What happens to people's Events after the parent cut.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeopleAfterCutV1 {
    /// `absent`.
    #[default]
    Absent,
    /// `held-fixed`.
    HeldFixed,
}

/// Why a member stopped before its horizon.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StopReasonV1 {
    /// `population-member-is-person`.
    #[default]
    PopulationMemberIsPerson,
    /// `participant-is-person`.
    ParticipantIsPerson,
}

/// An enum with a fixed set of wire texts.
trait Named: Copy + Default + PartialEq + 'static {
    const TABLE: &'static [(&'static str, Self)];

    fn name(self) -> &'static str {
        Self::TABLE
            .iter()
            .find(|(_, value)| *value == self)
            .map(|(text, _)| *text)
            .unwrap_or_default()
    }
}

impl Named for CounterfactualKindV1 {
    const TABLE: &'static [(&'static str, Self)] =
        &[("FRQ1", Self::Fork), ("ERQ1", Self::Ensemble)];
}

impl Named for ConditionV1 {
    const TABLE: &'static [(&'static str, Self)] = &[
        ("ordinary", Self::Ordinary),
        ("adversarial", Self::Adversarial),
    ];
}

impl Named for RequestedClaimV1 {
    const TABLE: &'static [(&'static str, Self)] = &[
        ("exact", Self::Exact),
        (
            "exact-authoritative-with-redacted-views",
            Self::ExactAuthoritativeWithRedactedViews,
        ),
        ("structural-only", Self::StructuralOnly),
        (
            "unverifiable-artifacts-missing",
            Self::UnverifiableArtifactsMissing,
        ),
        ("incompatible-profile", Self::IncompatibleProfile),
    ];
}

impl Named for MemberStateV1 {
    const TABLE: &'static [(&'static str, Self)] = &[
        ("complete", Self::Complete),
        ("incomplete", Self::Incomplete),
        ("failed", Self::Failed),
    ];
}

impl Named for CounterfactualClaimV1 {
    const TABLE: &'static [(&'static str, Self)] = &[
        (
            Self::ProfileRecomputation.as_str(),
            Self::ProfileRecomputation,
        ),
        (
            Self::RecordedCounterfactual.as_str(),
            Self::RecordedCounterfactual,
        ),
    ];
}

impl Named for ReplayTierV1 {
    const TABLE: &'static [(&'static str, Self)] =
        &[("strict", Self::Strict), ("recorded", Self::Recorded)];
}

impl Named for PeopleAfterCutV1 {
    const TABLE: &'static [(&'static str, Self)] =
        &[("absent", Self::Absent), ("held-fixed", Self::HeldFixed)];
}

impl Named for StopReasonV1 {
    const TABLE: &'static [(&'static str, Self)] = &[
        (
            "population-member-is-person",
            Self::PopulationMemberIsPerson,
        ),
        ("participant-is-person", Self::ParticipantIsPerson),
    ];
}

impl ReplayTierV1 {
    /// The tier the execution profile of a request fixes: strict for a
    /// deterministic profile, and recorded, which claims less, for any other.
    #[must_use]
    pub fn of_profile(profile_id: &str) -> Self {
        if matches!(
            profile_id,
            "deterministic-local-v1" | "deterministic-air-gapped-v1"
        ) {
            Self::Strict
        } else {
            Self::Recorded
        }
    }

    /// What a result of this tier claims.
    #[must_use]
    pub const fn claim(self) -> CounterfactualClaimV1 {
        match self {
            Self::Strict => CounterfactualClaimV1::ProfileRecomputation,
            Self::Recorded => CounterfactualClaimV1::RecordedCounterfactual,
        }
    }

    /// The wire text of the tier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

impl PeopleAfterCutV1 {
    /// The wire text of the label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

impl StopReasonV1 {
    /// The wire text of the reason.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

impl ConditionV1 {
    /// The wire text of the condition.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

impl RequestedClaimV1 {
    /// The served kebab-case text of the claim.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

impl MemberStateV1 {
    /// The wire text of the state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.name()
    }
}

/// A reader that records failed bound checks in `ok`.
///
/// Truncated or malformed input is left to the re-encode comparison.
struct Reader<'a> {
    rest: &'a [u8],
    ok: bool,
}

impl<'a> Reader<'a> {
    const fn new(payload: &'a [u8]) -> Self {
        Self {
            rest: payload,
            ok: true,
        }
    }

    const fn require(&mut self, condition: bool) {
        self.ok &= condition;
    }

    const fn take(&mut self, count: usize) -> &'a [u8] {
        let Some((taken, rest)) = self.rest.split_at_checked(count) else {
            return &[];
        };
        self.rest = rest;
        taken
    }

    fn head(&mut self, major: u8) -> u64 {
        let initial = self.take(1).first().copied().unwrap_or(0xff);
        self.require(initial >> 5 == major);
        match initial & 0x1f {
            info @ 0..=23 => u64::from(info),
            info @ 24..=27 => self.number(1 << (info - 24)),
            _ => 0,
        }
    }

    fn number(&mut self, width: usize) -> u64 {
        let mut padded = [0; 8];
        let bytes = self.take(width);
        padded[8 - bytes.len()..].copy_from_slice(bytes);
        u64::from_be_bytes(padded)
    }

    fn uint_in(&mut self, min: u64, max: u64) -> u64 {
        let value = self.head(0);
        self.require((min..=max).contains(&value));
        value
    }

    fn uint(&mut self) -> u64 {
        self.head(0)
    }

    fn safe_uint(&mut self, min: u64) -> u64 {
        self.uint_in(min, MAX_SAFE_INTEGER)
    }

    fn int(&mut self) -> i64 {
        let negative = self.rest.first().is_some_and(|byte| byte >> 5 == 1);
        let argument = self.head(u8::from(negative));
        self.require(argument <= MAX_SAFE_INTEGER - u64::from(negative));
        let magnitude = i64::try_from(argument).unwrap_or_default();
        if negative {
            -1 - magnitude
        } else {
            magnitude
        }
    }

    fn array(&mut self, count: u64) {
        let found = self.head(4);
        self.require(found == count);
    }

    fn array_in(&mut self, min: u64, max: u64) -> usize {
        let count = self.head(4);
        self.require((min..=max).contains(&count));
        usize::try_from(count).unwrap_or_default()
    }

    fn text(&mut self) -> &'a str {
        let length = self.head(3);
        let bytes = self.take(usize::try_from(length).unwrap_or(usize::MAX));
        self.or_fail(std::str::from_utf8(bytes).ok(), "")
    }

    fn or_fail<T>(&mut self, value: Option<T>, fallback: T) -> T {
        self.require(value.is_some());
        value.unwrap_or(fallback)
    }

    fn checked_text(&mut self, valid: fn(&str) -> bool) -> String {
        let text = self.text();
        self.require(valid(text));
        text.to_owned()
    }

    fn ulid(&mut self) -> Ulid {
        let parsed = Ulid::from_string(self.text()).ok();
        self.or_fail(parsed, Ulid::nil())
    }

    fn digest(&mut self) -> [u8; 32] {
        let parsed = hex_digest(self.text());
        self.or_fail(parsed, [0; 32])
    }

    fn boolean(&mut self) -> bool {
        let byte = self.take(1).first().copied().unwrap_or(NULL);
        self.require(matches!(byte, 0xf4 | 0xf5));
        byte == 0xf5
    }

    fn is_null(&mut self) -> bool {
        let null = self.rest.first() == Some(&NULL);
        if null {
            self.rest = self.rest.get(1..).unwrap_or_default();
        }
        null
    }

    fn opt<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.is_null() {
            None
        } else {
            Some(read(self))
        }
    }

    fn choice<T: Named>(&mut self) -> T {
        let text = self.text();
        let found = T::TABLE.iter().find(|(name, _)| *name == text);
        self.or_fail(found.map(|(_, value)| *value), T::default())
    }

    fn header(&mut self) {
        self.version(1);
    }

    fn version(&mut self, expected: u64) {
        let version = self.head(0);
        self.require(version == expected);
    }

    fn magic_version(&mut self, magic: &str, version: u64) {
        let found = self.text();
        self.require(found == magic);
        self.version(version);
    }

    fn null(&mut self) {
        let null = self.is_null();
        self.require(null);
    }

    fn bytes(&mut self) -> &'a [u8] {
        let length = self.head(2);
        self.take(usize::try_from(length).unwrap_or(usize::MAX))
    }

    fn entity(&mut self) -> Ulid {
        let bytes = self.bytes();
        let parsed = <[u8; 16]>::try_from(bytes).ok().map(Ulid::from_bytes);
        self.or_fail(parsed, Ulid::nil())
    }

    fn magic(&mut self, magic: &str) {
        self.magic_version(magic, 1);
    }

    fn list<T: Wire>(&mut self, min: u64, max: u64) -> Vec<T> {
        let count = self.array_in(min, max);
        let mut items = Vec::new();
        while self.ok && items.len() < count {
            items.push(T::read(self));
        }
        items
    }
}

/// A value with one canonical wire form.
trait Wire: Sized {
    fn read(reader: &mut Reader<'_>) -> Self;
    fn write(&self, out: &mut Vec<u8>);
}

/// A whole payload that is decoded and re-encoded as one closed record.
trait Record: Wire {
    const MAX_BYTES: usize;
}

fn decode<T: Record>(payload: &[u8]) -> Result<T, RecordErrorV1> {
    if payload.len() > T::MAX_BYTES {
        return Err(RecordErrorV1::Corrupt);
    }
    let mut reader = Reader::new(payload);
    let value = T::read(&mut reader);
    let canonical = reader.ok && write_bytes(&value) == payload;
    canonical.then_some(value).ok_or(RecordErrorV1::Corrupt)
}

fn encode<T: Record>(value: &T) -> Result<Vec<u8>, RecordErrorV1> {
    let bytes = write_bytes(value);
    if bytes.len() > T::MAX_BYTES {
        return Err(RecordErrorV1::TooLarge);
    }
    decode::<T>(&bytes)
        .map(|_| bytes)
        .map_err(|_| RecordErrorV1::OutOfBounds)
}

fn write_bytes<T: Wire>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.write(&mut out);
    out
}

macro_rules! payload_methods {
    ($type:ty) => {
        impl $type {
            /// Encode the record, refusing a value outside its bounds.
            ///
            /// # Errors
            /// [`RecordErrorV1::TooLarge`] or [`RecordErrorV1::OutOfBounds`].
            pub fn to_payload(&self) -> Result<Vec<u8>, RecordErrorV1> {
                encode(self)
            }

            /// Read the record back from a stored payload.
            ///
            /// # Errors
            /// [`RecordErrorV1::Corrupt`] when the payload is not the canonical
            /// encoding of a record inside its bounds.
            pub fn from_payload(payload: &[u8]) -> Result<Self, RecordErrorV1> {
                decode(payload)
            }
        }
    };
}

// Declared after `payload_methods`, which they use.
mod plan_record;
pub mod replay;
mod result_record;

pub(super) fn put_ulid(out: &mut Vec<u8>, ulid: &Ulid) {
    cbor::text(out, &ulid.to_string());
}

pub(super) fn put_digest(out: &mut Vec<u8>, digest: &[u8; 32]) {
    cbor::text(out, &hex(digest));
}

fn put_null(out: &mut Vec<u8>) {
    out.push(NULL);
}

pub(super) fn put_opt<T>(
    out: &mut Vec<u8>,
    value: Option<&T>,
    write: impl FnOnce(&mut Vec<u8>, &T),
) {
    match value {
        Some(inner) => write(out, inner),
        None => put_null(out),
    }
}

fn put_list<T: Wire>(out: &mut Vec<u8>, items: &[T]) {
    cbor::array(out, items.len());
    for item in items {
        item.write(out);
    }
}

fn put_header(out: &mut Vec<u8>, magic: &str, fields: usize) {
    put_header_version(out, magic, 1, fields);
}

fn put_header_version(out: &mut Vec<u8>, magic: &str, version: u64, fields: usize) {
    cbor::array(out, fields);
    cbor::text(out, magic);
    cbor::unsigned(out, version);
}

fn put_uint(out: &mut Vec<u8>, value: u64) {
    cbor::unsigned(out, value);
}

fn small<T: TryFrom<u64> + Default>(value: u64) -> T {
    T::try_from(value).unwrap_or_default()
}

fn hex(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 15)],
            ]
        })
        .map(char::from)
        .collect()
}

fn hex_digest(text: &str) -> Option<[u8; 32]> {
    let nibbles = text
        .bytes()
        .map(|byte| char::from(byte).to_digit(16))
        .map(|digit| digit.map(|nibble| u8::try_from(nibble).unwrap_or_default()))
        .collect::<Option<Vec<u8>>>()?;
    if nibbles.len() != 64 {
        return None;
    }
    let bytes = nibbles
        .chunks_exact(2)
        .map(|pair| pair.iter().fold(0, |acc, nibble| acc * 16 + nibble))
        .collect::<Vec<u8>>();
    bytes.try_into().ok()
}

const fn is_lower_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn is_label(text: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&text.len()) && !text.chars().any(char::is_control)
}

fn is_domain_key(text: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&text.len())
        && text.starts_with(|ch: char| ch.is_ascii_lowercase())
        && text
            .bytes()
            .all(|byte| is_lower_alphanumeric(byte) || matches!(byte, b'_' | b'.' | b'-'))
}

fn is_slug_segment(segment: &str, first: bool) -> bool {
    !segment.is_empty()
        && segment.bytes().all(is_lower_alphanumeric)
        && (!first || segment.starts_with(|ch: char| ch.is_ascii_lowercase()))
}

fn is_slug(text: &str) -> bool {
    text.split('-')
        .enumerate()
        .all(|(index, segment)| is_slug_segment(segment, index == 0))
}

fn is_code(text: &str) -> bool {
    text.len() <= MAX_CODE_BYTES && is_slug(text)
}

fn is_version(text: &str) -> bool {
    text.starts_with(|ch: char| matches!(ch, '1'..='9')) && text.bytes().all(|b| b.is_ascii_digit())
}

fn is_profile_id(text: &str) -> bool {
    text.len() <= MAX_PROFILE_ID_BYTES
        && !text.starts_with(MODE_PROFILE_NAMESPACE)
        && text
            .rsplit_once("-v")
            .is_some_and(|(slug, version)| is_slug(slug) && is_version(version))
}

impl Reader<'_> {
    fn label(&mut self) -> String {
        self.checked_text(is_label)
    }

    fn horizon(&mut self) -> u16 {
        small(self.uint_in(1, MAX_HORIZON_TICKS))
    }

    fn profile_id(&mut self) -> String {
        self.checked_text(is_profile_id)
    }

    fn code(&mut self) -> String {
        self.checked_text(is_code)
    }
}

impl Wire for [u8; 32] {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.digest()
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_digest(out, self);
    }
}

/// A Scenario Room revision reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomRevisionRefV1 {
    /// The room.
    pub room_id: Ulid,
    /// The revision, 1 to 2^53-1.
    pub revision: u64,
    /// The provenance digest of the revision.
    pub provenance_digest: [u8; 32],
}

impl Wire for RoomRevisionRefV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(3);
        Self {
            room_id: reader.ulid(),
            revision: reader.safe_uint(1),
            provenance_digest: reader.digest(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 3);
        put_ulid(out, &self.room_id);
        put_uint(out, self.revision);
        put_digest(out, &self.provenance_digest);
    }
}

/// The cut of the parent Timeline a Fork starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentCutV1 {
    /// The parent Timeline.
    pub timeline_id: Ulid,
    /// The sequence of the cut, 1 to 2^53-1.
    pub seq: u64,
}

impl Wire for ParentCutV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        Self {
            timeline_id: reader.ulid(),
            seq: reader.safe_uint(1),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_ulid(out, &self.timeline_id);
        put_uint(out, self.seq);
    }
}

/// The room and grant consent references of a claim, which may be equal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentRefsV1 {
    /// The room consent.
    pub room: Ulid,
    /// The grant consent.
    pub grant: Ulid,
}

impl Wire for ConsentRefsV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        Self {
            room: reader.ulid(),
            grant: reader.ulid(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_ulid(out, &self.room);
        put_ulid(out, &self.grant);
    }
}

/// A reference to one Event on one Timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRefV1 {
    /// The Timeline holding the Event.
    pub timeline_id: Ulid,
    /// The Event.
    pub event_id: Ulid,
}

impl Wire for EventRefV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        Self {
            timeline_id: reader.ulid(),
            event_id: reader.ulid(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        put_ulid(out, &self.timeline_id);
        put_ulid(out, &self.event_id);
    }
}

/// The host claim record of a Fork or an Ensemble.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimRecordV1 {
    /// A Fork claim has one member, an Ensemble claim two to sixteen.
    pub kind: CounterfactualKindV1,
    /// The requesting Principal.
    pub principal_id: Ulid,
    /// The actor entity.
    pub actor_entity_id: Ulid,
    /// The Decision Preview the request names.
    pub preview_id: Ulid,
    /// The Scenario Room revision.
    pub scenario_room: RoomRevisionRefV1,
    /// The parent cut.
    pub parent_cut: ParentCutV1,
    /// The horizon, 1 to 65,535 Ticks.
    pub horizon_ticks: u16,
    /// The execution profile identifier.
    pub profile_id: String,
    /// The raw digest of the installed EPF1.
    pub profile_digest: [u8; 32],
    /// The trust policy digest.
    pub trust_policy_digest: [u8; 32],
    /// The consent references.
    pub consent_refs: ConsentRefsV1,
    /// The member count: 1 for a Fork, 2 to 16 for an Ensemble.
    pub member_count: u8,
    /// The request content Event on the actor root.
    pub request_content_ref: EventRefV1,
    /// The execution-mode profile digest.
    pub mode_profile_digest: [u8; 32],
}

impl CounterfactualKindV1 {
    fn member_range(self) -> (u64, u64) {
        match self {
            Self::Fork => (1, 1),
            Self::Ensemble => (2, u64::from(MAX_MEMBERS)),
        }
    }
}

impl Wire for ClaimRecordV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(15);
        let kind = reader.choice::<CounterfactualKindV1>();
        reader.header();
        let (principal_id, actor_entity_id, preview_id) =
            (reader.ulid(), reader.ulid(), reader.ulid());
        let scenario_room = RoomRevisionRefV1::read(reader);
        let parent_cut = ParentCutV1::read(reader);
        let horizon_ticks = reader.horizon();
        let profile_id = reader.profile_id();
        let (profile_digest, trust_policy_digest) = (reader.digest(), reader.digest());
        let consent_refs = ConsentRefsV1::read(reader);
        let (min, max) = kind.member_range();
        let member_count = small(reader.uint_in(min, max));
        let request_content_ref = EventRefV1::read(reader);
        let mode_profile_digest = reader.digest();
        Self {
            kind,
            principal_id,
            actor_entity_id,
            preview_id,
            scenario_room,
            parent_cut,
            horizon_ticks,
            profile_id,
            profile_digest,
            trust_policy_digest,
            consent_refs,
            member_count,
            request_content_ref,
            mode_profile_digest,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header(out, self.kind.name(), 15);
        put_ulid(out, &self.principal_id);
        put_ulid(out, &self.actor_entity_id);
        put_ulid(out, &self.preview_id);
        self.scenario_room.write(out);
        self.parent_cut.write(out);
        put_uint(out, u64::from(self.horizon_ticks));
        cbor::text(out, &self.profile_id);
        put_digest(out, &self.profile_digest);
        put_digest(out, &self.trust_policy_digest);
        self.consent_refs.write(out);
        put_uint(out, u64::from(self.member_count));
        self.request_content_ref.write(out);
        put_digest(out, &self.mode_profile_digest);
    }
}

impl Record for ClaimRecordV1 {
    const MAX_BYTES: usize = MAX_RECORD_BYTES;
}

payload_methods!(ClaimRecordV1);

const REPLAY_TEXT_HEAD: [u8; 5] = [0x64, b'R', b'R', b'Q', b'1'];

fn array_head_tail(payload: &[u8]) -> Option<&[u8]> {
    let (first, rest) = payload.split_first()?;
    match *first {
        0x80..=0x97 => Some(rest),
        0x98 => one_byte_head_tail(rest),
        0x99 => two_byte_head_tail(rest),
        _ => None,
    }
}

fn one_byte_head_tail(rest: &[u8]) -> Option<&[u8]> {
    let (count, tail) = rest.split_first()?;
    (*count >= 24).then_some(tail)
}

fn two_byte_head_tail(rest: &[u8]) -> Option<&[u8]> {
    let (count, tail) = rest.split_first_chunk::<2>()?;
    (u16::from_be_bytes(*count) >= 256).then_some(tail)
}

/// Whether `payload` is a record-sized array in shortest form whose first field is the text `RRQ1`.
#[must_use]
pub fn is_replay_claim(payload: &[u8]) -> bool {
    payload.len() <= MAX_RECORD_BYTES
        && array_head_tail(payload).is_some_and(|tail| tail.starts_with(&REPLAY_TEXT_HEAD))
}

/// One requested Intervention of a canonical request array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterventionRequestV1 {
    /// The effective Tick, 0 to 2^53-1.
    pub effective_tick: u64,
    /// The ordinal, 0 to 1,023.
    pub ordinal: u16,
    /// The target entity.
    pub target_entity_id: Ulid,
    /// The target field, a domain key.
    pub field: String,
    /// The value in micro-units, -(2^53-1) to 2^53-1.
    pub value_micro: i64,
    /// The rationale, a label, or `None` when absent.
    pub rationale: Option<String>,
}

impl Wire for InterventionRequestV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(6);
        Self {
            effective_tick: reader.safe_uint(0),
            ordinal: small(reader.uint_in(0, MAX_ORDINAL)),
            target_entity_id: reader.ulid(),
            field: reader.checked_text(is_domain_key),
            value_micro: reader.int(),
            rationale: reader.opt(Reader::label),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 6);
        put_uint(out, self.effective_tick);
        put_uint(out, u64::from(self.ordinal));
        put_ulid(out, &self.target_entity_id);
        cbor::text(out, &self.field);
        out.extend(intervention_value_cbor_v1(self.value_micro));
        put_opt(out, self.rationale.as_ref(), |out, text| {
            cbor::text(out, text);
        });
    }
}

/// The canonical request array of a Fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkRequestV1 {
    /// The Decision Preview of the request path.
    pub preview_id: Ulid,
    /// The parent cut.
    pub parent_cut: ParentCutV1,
    /// The horizon, 1 to 65,535 Ticks.
    pub horizon_ticks: u16,
    /// The execution profile identifier.
    pub profile_id: String,
    /// The Fork label.
    pub label: String,
    /// One to 1,024 Interventions in request order.
    pub interventions: Vec<InterventionRequestV1>,
}

impl Wire for ForkRequestV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(6);
        Self {
            preview_id: reader.ulid(),
            parent_cut: ParentCutV1::read(reader),
            horizon_ticks: reader.horizon(),
            profile_id: reader.profile_id(),
            label: reader.label(),
            interventions: reader.list(1, MAX_INTERVENTIONS),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 6);
        put_ulid(out, &self.preview_id);
        self.parent_cut.write(out);
        put_uint(out, u64::from(self.horizon_ticks));
        cbor::text(out, &self.profile_id);
        cbor::text(out, &self.label);
        put_list(out, &self.interventions);
    }
}

impl Record for ForkRequestV1 {
    const MAX_BYTES: usize = MAX_CONTENT_BYTES;
}

impl ForkRequestV1 {
    /// The canonical bytes of the request array.
    ///
    /// # Errors
    /// [`RecordErrorV1::OutOfBounds`] or [`RecordErrorV1::TooLarge`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, RecordErrorV1> {
        encode(self)
    }

    /// Read a request array back from its canonical bytes.
    ///
    /// # Errors
    /// [`RecordErrorV1::Corrupt`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordErrorV1> {
        decode(bytes)
    }

    /// The digest that binds the whole request.
    ///
    /// # Errors
    /// The errors of [`ForkRequestV1::to_bytes`].
    pub fn request_digest(&self) -> Result<[u8; 32], RecordErrorV1> {
        self.to_bytes()
            .map(|bytes| digest_of(&request_preimage(FORK_REQUEST_TAG, &bytes)))
    }
}

/// One measured quantity an Ensemble request names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasureRequestV1 {
    /// The state schema, a domain key.
    pub state_schema_id: String,
    /// The measured entity.
    pub entity_id: Ulid,
    /// The measured field, a domain key.
    pub field: String,
}

impl Wire for MeasureRequestV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(3);
        Self {
            state_schema_id: reader.checked_text(is_domain_key),
            entity_id: reader.entity(),
            field: reader.checked_text(is_domain_key),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 3);
        cbor::text(out, &self.state_schema_id);
        cbor::bytes(out, &self.entity_id.to_bytes());
        cbor::text(out, &self.field);
    }
}

impl Reader<'_> {
    /// Up to sixteen distinct measures, in request order.
    fn measures(&mut self) -> Vec<MeasureRequestV1> {
        let measures: Vec<MeasureRequestV1> = self.list(0, u64::from(MAX_MEASURES));
        let distinct = measures
            .iter()
            .enumerate()
            .all(|(index, measure)| !measures[..index].contains(measure));
        self.require(distinct);
        measures
    }
}

/// One member of the canonical request array of an Ensemble.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleForkRequestV1 {
    /// The member label.
    pub label: String,
    /// The member condition.
    pub condition: ConditionV1,
    /// One to 1,024 Interventions in request order.
    pub interventions: Vec<InterventionRequestV1>,
}

impl Wire for EnsembleForkRequestV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(6);
        let member = Self {
            label: reader.label(),
            condition: reader.choice(),
            interventions: reader.list(1, MAX_INTERVENTIONS),
        };
        // The replicate count, reissue mode and minimum are not yet requested.
        reader.null();
        reader.null();
        reader.null();
        member
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 6);
        cbor::text(out, &self.label);
        cbor::text(out, self.condition.name());
        put_list(out, &self.interventions);
        put_null(out);
        put_null(out);
        put_null(out);
    }
}

/// The canonical request array of an Ensemble.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleRequestV1 {
    /// The Decision Preview of the request path.
    pub preview_id: Ulid,
    /// The parent cut.
    pub parent_cut: ParentCutV1,
    /// The horizon, 1 to 65,535 Ticks.
    pub horizon_ticks: u16,
    /// The execution profile identifier.
    pub profile_id: String,
    /// Two to sixteen members in ordinal order.
    pub forks: Vec<EnsembleForkRequestV1>,
    /// Up to sixteen distinct measures in request order.
    pub measures: Vec<MeasureRequestV1>,
}

impl Wire for EnsembleRequestV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(6);
        Self {
            preview_id: reader.ulid(),
            parent_cut: ParentCutV1::read(reader),
            horizon_ticks: reader.horizon(),
            profile_id: reader.profile_id(),
            forks: reader.list(2, u64::from(MAX_MEMBERS)),
            measures: reader.measures(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 6);
        put_ulid(out, &self.preview_id);
        self.parent_cut.write(out);
        put_uint(out, u64::from(self.horizon_ticks));
        cbor::text(out, &self.profile_id);
        put_list(out, &self.forks);
        put_list(out, &self.measures);
    }
}

impl Record for EnsembleRequestV1 {
    const MAX_BYTES: usize = MAX_CONTENT_BYTES;
}

impl EnsembleRequestV1 {
    /// The canonical bytes of the request array.
    ///
    /// # Errors
    /// [`RecordErrorV1::OutOfBounds`] or [`RecordErrorV1::TooLarge`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, RecordErrorV1> {
        encode(self)
    }

    /// Read a request array back from its canonical bytes.
    ///
    /// # Errors
    /// [`RecordErrorV1::Corrupt`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordErrorV1> {
        decode(bytes)
    }

    /// The digest that binds the whole request.
    ///
    /// # Errors
    /// The errors of [`EnsembleRequestV1::to_bytes`].
    pub fn request_digest(&self) -> Result<[u8; 32], RecordErrorV1> {
        self.to_bytes()
            .map(|bytes| digest_of(&request_preimage(ENSEMBLE_REQUEST_TAG, &bytes)))
    }
}

fn request_preimage(tag: u8, request: &[u8]) -> Vec<u8> {
    [REQUEST_DOMAIN, &[tag], request].concat()
}

fn digest_of(preimage: &[u8]) -> [u8; 32] {
    *blake3::hash(preimage).as_bytes()
}

/// Whether a Fork request fits one content Event.
///
/// `request_len` is its canonical byte length, checked against the longest
/// claim text.
#[must_use]
pub const fn fork_request_fits(request_len: usize) -> bool {
    request_len.saturating_add(FORK_CONTENT_OVERHEAD) <= MAX_CONTENT_BYTES
}

/// Whether an Ensemble request fits one content Event.
///
/// `request_len` is its canonical byte length and `plan_len` the longest byte
/// length of its plan record, checked against the longest claim text.
#[must_use]
pub const fn ensemble_request_fits(request_len: usize, plan_len: usize) -> bool {
    request_len
        .saturating_add(ENSEMBLE_CONTENT_OVERHEAD)
        .saturating_add(plan_len)
        <= MAX_CONTENT_BYTES
}

/// The request content record of a Fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkContentV1 {
    /// The canonical request.
    pub request: ForkRequestV1,
    /// The request digest.
    pub request_digest: [u8; 32],
    /// The plan digest of the Fork.
    pub plan_digest: [u8; 32],
    /// The consent epoch of the admission decision.
    pub consent_epoch: u64,
    /// The consent decision digest of the admission decision.
    pub consent_decision_digest: [u8; 32],
    /// The requested replay claim.
    pub replay_claim: RequestedClaimV1,
}

impl Wire for ForkContentV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(8);
        reader.magic("FRC1");
        Self {
            request: ForkRequestV1::read(reader),
            request_digest: reader.digest(),
            plan_digest: reader.digest(),
            consent_epoch: reader.uint(),
            consent_decision_digest: reader.digest(),
            replay_claim: reader.choice(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header(out, "FRC1", 8);
        self.request.write(out);
        put_digest(out, &self.request_digest);
        put_digest(out, &self.plan_digest);
        put_uint(out, self.consent_epoch);
        put_digest(out, &self.consent_decision_digest);
        cbor::text(out, self.replay_claim.name());
    }
}

impl Record for ForkContentV1 {
    const MAX_BYTES: usize = MAX_CONTENT_BYTES;
}

payload_methods!(ForkContentV1);

/// The request content record of an Ensemble.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleContentV1 {
    /// The canonical request.
    pub request: EnsembleRequestV1,
    /// The request digest.
    pub request_digest: [u8; 32],
    /// The digest of the plan record's bytes.
    pub ensemble_plan_digest: [u8; 32],
    /// The plan record, which holds the plan digest of each member.
    pub plan: EnsemblePlanRecordV1,
    /// The consent epoch of the admission decision.
    pub consent_epoch: u64,
    /// The consent decision digest of the admission decision.
    pub consent_decision_digest: [u8; 32],
    /// The requested replay claim.
    pub replay_claim: RequestedClaimV1,
}

impl Wire for EnsembleContentV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(9);
        reader.magic_version("ERC1", 2);
        let request = EnsembleRequestV1::read(reader);
        let request_digest = reader.digest();
        let ensemble_plan_digest = reader.digest();
        let plan = reader.plan_record();
        reader.require(plan.members.len() == request.forks.len());
        Self {
            request,
            request_digest,
            ensemble_plan_digest,
            plan,
            consent_epoch: reader.uint(),
            consent_decision_digest: reader.digest(),
            replay_claim: reader.choice(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header_version(out, "ERC1", 2, 9);
        self.request.write(out);
        put_digest(out, &self.request_digest);
        put_digest(out, &self.ensemble_plan_digest);
        cbor::bytes(out, &write_bytes(&self.plan));
        put_uint(out, self.consent_epoch);
        put_digest(out, &self.consent_decision_digest);
        cbor::text(out, self.replay_claim.name());
    }
}

impl Record for EnsembleContentV1 {
    const MAX_BYTES: usize = MAX_CONTENT_BYTES;
}

payload_methods!(EnsembleContentV1);

/// The failure of a member: a code and whether a retry may succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureV1 {
    /// A lower-case kebab-case code of at most 64 bytes.
    pub code: String,
    /// Whether the failure is retryable.
    pub retryable: bool,
}

impl Wire for FailureV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(2);
        Self {
            code: reader.code(),
            retryable: reader.boolean(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        cbor::text(out, &self.code);
        cbor::boolean(out, self.retryable);
    }
}

/// The provenance record of a committed Fork generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkProvenanceV1 {
    /// The descriptor hash.
    pub descriptor_hash: [u8; 32],
    /// The sequence of the parent Logical Head.
    pub parent_logical_head_seq: u64,
    /// The digest of the parent Logical Head.
    pub parent_logical_head_digest: [u8; 32],
    /// The sequence of the Tick boundary.
    pub tick_boundary_seq: u64,
    /// The scheduler seed.
    pub scheduler_seed: [u8; 32],
    /// The plugin composition hash.
    pub plugin_composition_hash: [u8; 32],
}

impl Wire for ForkProvenanceV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(6);
        Self {
            descriptor_hash: reader.digest(),
            parent_logical_head_seq: reader.uint(),
            parent_logical_head_digest: reader.digest(),
            tick_boundary_seq: reader.uint(),
            scheduler_seed: reader.digest(),
            plugin_composition_hash: reader.digest(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 6);
        put_digest(out, &self.descriptor_hash);
        put_uint(out, self.parent_logical_head_seq);
        put_digest(out, &self.parent_logical_head_digest);
        put_uint(out, self.tick_boundary_seq);
        put_digest(out, &self.scheduler_seed);
        put_digest(out, &self.plugin_composition_hash);
    }
}

/// The labels of a member result: what it recomputed and how it ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberLabelsV1 {
    /// What the member recomputed.
    pub counterfactual_claim: CounterfactualClaimV1,
    /// Its replay tier.
    pub tier: ReplayTierV1,
    /// What happens to people's Events after the cut.
    pub people_after_cut: PeopleAfterCutV1,
    /// Why it stopped before its horizon.
    pub stop_reason: Option<StopReasonV1>,
}

/// The place of a member in its Ensemble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnsembleRefV1 {
    /// The Ensemble's replicate identifier.
    pub replicate_ensemble_id: [u8; 32],
    /// The condition, 0 to 15.
    pub condition_index: u8,
    /// The replicate of the condition, 0 to 15.
    pub replicate_index: u8,
}

impl MemberLabelsV1 {
    /// A strict profile recomputation with no person after the cut that ran
    /// to its end.
    pub const RECOMPUTED: Self = Self {
        counterfactual_claim: CounterfactualClaimV1::ProfileRecomputation,
        tier: ReplayTierV1::Strict,
        people_after_cut: PeopleAfterCutV1::Absent,
        stop_reason: None,
    };
}

impl Wire for EnsembleRefV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(3);
        Self {
            replicate_ensemble_id: reader.digest(),
            condition_index: reader.index(),
            replicate_index: reader.index(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 3);
        put_digest(out, &self.replicate_ensemble_id);
        put_uint(out, u64::from(self.condition_index));
        put_uint(out, u64::from(self.replicate_index));
    }
}

impl Reader<'_> {
    /// A member, condition or replicate index.
    fn index(&mut self) -> u8 {
        small(self.uint_in(0, u64::from(MAX_MEMBERS) - 1))
    }

    fn member_labels(&mut self) -> MemberLabelsV1 {
        MemberLabelsV1 {
            counterfactual_claim: self.choice(),
            tier: self.choice(),
            people_after_cut: self.choice(),
            stop_reason: self.opt(Self::choice),
        }
    }
}

fn put_member_labels(out: &mut Vec<u8>, labels: MemberLabelsV1) {
    cbor::text(out, labels.counterfactual_claim.name());
    cbor::text(out, labels.tier.name());
    cbor::text(out, labels.people_after_cut.name());
    put_opt(out, labels.stop_reason.as_ref(), |out, reason| {
        cbor::text(out, reason.name());
    });
}

/// The result record of one member of a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberResultV1 {
    /// The claim, a Fork or Ensemble identifier.
    pub claim_event_id: Ulid,
    /// The member, 0 to 15.
    pub member: u8,
    /// The terminal state.
    pub state: MemberStateV1,
    /// The Fork Timeline.
    pub timeline_id: Option<Ulid>,
    /// The committed Fork generation, 1 to 2^53-1.
    pub fork_generation: Option<u64>,
    /// The last committed Tick, 0 to 2^53-1.
    pub committed_through_tick: Option<u64>,
    /// The suffix digest.
    pub suffix_digest: Option<[u8; 32]>,
    /// The digest of the sealed result record.
    pub cfr1_digest: Option<[u8; 32]>,
    /// The failure.
    pub failure: Option<FailureV1>,
    /// The Fork provenance of the committed generation.
    pub fork_provenance: Option<ForkProvenanceV1>,
    /// What the member recomputed and how it ended.
    pub labels: MemberLabelsV1,
    /// The member's place in an Ensemble; `None` for a single Fork.
    pub ensemble: Option<EnsembleRefV1>,
}

fn all(flags: &[bool]) -> bool {
    flags.iter().all(|flag| *flag)
}

impl MemberResultV1 {
    fn closed_composition(&self) -> bool {
        self.cfr1_digest.is_none()
            && self.failure.as_ref().is_some_and(|failure| {
                failure.code == CLOSED_COMPOSITION_CODE && !failure.retryable
            })
    }

    fn complete_fields(&self) -> bool {
        all(&[
            self.timeline_id.is_some(),
            self.fork_generation.is_some(),
            self.committed_through_tick.is_some(),
            self.suffix_digest.is_some(),
            self.cfr1_digest.is_some(),
            self.fork_provenance.is_some(),
            self.failure.is_none(),
        ])
    }

    fn incomplete_fields(&self) -> bool {
        all(&[
            self.timeline_id.is_some(),
            self.fork_generation.is_some(),
            self.failure.is_some(),
            self.fork_provenance.is_some(),
            self.suffix_digest.is_none(),
            self.committed_through_tick.is_some() || self.closed_composition(),
        ])
    }

    fn failed_fields(&self) -> bool {
        all(&[
            self.failure.is_some(),
            self.fork_generation.is_none(),
            self.committed_through_tick.is_none(),
            self.suffix_digest.is_none(),
            self.cfr1_digest.is_none(),
            self.fork_provenance.is_none(),
        ])
    }

    fn fields_agree_with_state(&self) -> bool {
        match self.state {
            MemberStateV1::Complete => self.complete_fields(),
            MemberStateV1::Incomplete => self.incomplete_fields(),
            MemberStateV1::Failed => self.failed_fields(),
        }
    }
}

impl Wire for MemberResultV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(17);
        reader.magic_version("CMR1", 2);
        let result = Self {
            claim_event_id: reader.ulid(),
            member: small(reader.uint_in(0, u64::from(MAX_MEMBERS) - 1)),
            state: reader.choice(),
            timeline_id: reader.opt(Reader::ulid),
            fork_generation: reader.opt(|reader| reader.safe_uint(1)),
            committed_through_tick: reader.opt(|reader| reader.safe_uint(0)),
            suffix_digest: reader.opt(Reader::digest),
            cfr1_digest: reader.opt(Reader::digest),
            failure: reader.opt(FailureV1::read),
            fork_provenance: reader.opt(ForkProvenanceV1::read),
            labels: reader.member_labels(),
            ensemble: reader.opt(EnsembleRefV1::read),
        };
        reader.require(result.fields_agree_with_state());
        result
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header_version(out, "CMR1", 2, 17);
        put_ulid(out, &self.claim_event_id);
        put_uint(out, u64::from(self.member));
        cbor::text(out, self.state.name());
        put_opt(out, self.timeline_id.as_ref(), put_ulid);
        put_opt(out, self.fork_generation.as_ref(), |out, value| {
            put_uint(out, *value);
        });
        put_opt(out, self.committed_through_tick.as_ref(), |out, value| {
            put_uint(out, *value);
        });
        put_opt(out, self.suffix_digest.as_ref(), put_digest);
        put_opt(out, self.cfr1_digest.as_ref(), put_digest);
        put_opt(out, self.failure.as_ref(), |out, failure| {
            failure.write(out);
        });
        put_opt(out, self.fork_provenance.as_ref(), |out, provenance| {
            provenance.write(out);
        });
        put_member_labels(out, self.labels);
        put_opt(out, self.ensemble.as_ref(), |out, ensemble| {
            ensemble.write(out);
        });
    }
}

impl Record for MemberResultV1 {
    const MAX_BYTES: usize = MAX_RECORD_BYTES;
}

payload_methods!(MemberResultV1);

/// The terminal marker of a claim on the host Timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalMarkerV1 {
    /// The claim the marker ends.
    pub claim_event_id: Ulid,
    /// The terminal state.
    pub state: MemberStateV1,
    /// The code, present only with an incomplete or failed state.
    pub code: Option<String>,
}

impl Wire for TerminalMarkerV1 {
    fn read(reader: &mut Reader<'_>) -> Self {
        reader.array(5);
        reader.magic("CTM1");
        let marker = Self {
            claim_event_id: reader.ulid(),
            state: reader.choice(),
            code: reader.opt(Reader::code),
        };
        reader.require(marker.code.is_none() || marker.state != MemberStateV1::Complete);
        marker
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_header(out, "CTM1", 5);
        put_ulid(out, &self.claim_event_id);
        cbor::text(out, self.state.name());
        put_opt(out, self.code.as_ref(), |out, code| cbor::text(out, code));
    }
}

impl Record for TerminalMarkerV1 {
    const MAX_BYTES: usize = MAX_RECORD_BYTES;
}

payload_methods!(TerminalMarkerV1);

/// The authorization digest of a value shared by Interventions.
///
/// It hashes the sorted set of their distinct consent decision digests.
#[must_use]
pub fn authorization_digest(decisions: impl IntoIterator<Item = [u8; 32]>) -> [u8; 32] {
    let decisions: BTreeSet<[u8; 32]> = decisions.into_iter().collect();
    digest_of(&authorization_preimage(&decisions))
}

fn authorization_preimage(decisions: &BTreeSet<[u8; 32]>) -> Vec<u8> {
    let mut out = AUTHORIZATION_DOMAIN.to_vec();
    cbor::array(&mut out, decisions.len());
    for decision in decisions {
        put_digest(&mut out, decision);
    }
    out
}

/// The frozen value descriptors of one plan.
///
/// There is one per distinct value digest, in ascending digest order.
///
/// `values` pairs the value digest of each Intervention with its consent
/// decision digest, and `request_digest` is the digest of the content record
/// that carries the values.
#[must_use]
pub fn value_descriptors(
    values: &[([u8; 32], [u8; 32])],
    request_digest: [u8; 32],
) -> Vec<FrozenArtifactDescriptorV1> {
    let mut decisions: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    for (value, decision) in values {
        decisions.entry(*value).or_default().push(*decision);
    }
    decisions
        .into_iter()
        .map(|(artifact_digest, decisions)| FrozenArtifactDescriptorV1 {
            schema_id: INTERVENTION_VALUE_SCHEMA_ID,
            artifact_digest,
            authorization_digest: authorization_digest(decisions),
            provenance_digest: request_digest,
        })
        .collect()
}

fn derive_material(context: &str, entity: Ulid, member: u8) -> [u8; 32] {
    blake3::derive_key(context, &worker_material(entity, member))
}

fn worker_material(entity: Ulid, member: u8) -> [u8; 17] {
    let mut material = [member; 17];
    material[..16].copy_from_slice(&entity.to_bytes());
    material
}

pub(super) fn truncated(key: [u8; 32]) -> [u8; 16] {
    key.first_chunk().copied().unwrap_or_default()
}

/// The plan identifier of one member of a request entity.
#[must_use]
pub fn plan_id(request_entity: Ulid, member: u8) -> [u8; 16] {
    truncated(derive_material(PLAN_ID_CONTEXT, request_entity, member))
}

/// The Fork admission operation digest of one member of a claim.
#[must_use]
pub fn fork_operation(claim_event_id: Ulid, member: u8) -> [u8; 32] {
    derive_material(FORK_OPERATION_CONTEXT, claim_event_id, member)
}

/// The identities the worker passes to the engine for one member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerIdentitiesV1 {
    /// The result identifier.
    pub result_id: [u8; 16],
    /// The admission frontier identifier.
    pub frontier_id: [u8; 16],
    /// The admission invalidation identifier.
    pub invalidation_id: [u8; 16],
    /// The admission provenance digest.
    pub provenance_digest: [u8; 32],
}

/// Derive the worker identities of one member of a claim.
///
/// A restarted worker derives the same values.
#[must_use]
pub fn worker_identities(claim_event_id: Ulid, member: u8) -> WorkerIdentitiesV1 {
    let derive = |context| derive_material(context, claim_event_id, member);
    WorkerIdentitiesV1 {
        result_id: truncated(derive(RESULT_ID_CONTEXT)),
        frontier_id: truncated(derive(FRONTIER_ID_CONTEXT)),
        invalidation_id: truncated(derive(INVALIDATION_ID_CONTEXT)),
        provenance_digest: derive(ADMISSION_PROVENANCE_CONTEXT),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

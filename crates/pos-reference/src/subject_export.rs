//! Offline check of a saved Subject Export, without a Gateway, network or
//! credential.
//!
//! A saved export is a directory holding `signature.json`, the
//! `manifest_signature` object of the export page, and `members/<index>.cbor`,
//! the exact bytes of every member that has bytes. The check verifies the
//! signature of the `EXM2` manifest with a key the caller trusts, every member
//! against its manifest digest, and every Replay record of the `EXP1` member.
//!
//! It folds no Events, so results are not re-computed and it never says that a
//! published result is correct.
//! The layouts are implemented here from the published formats; no `PiglorOS`
//! implementation crate is used.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;

use ciborium::value::Value;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::bounded_input::{read_bounded, BoundedInputError};

/// The `owner/role/` part of an export key line: `piglor-gateway` and role 11.
const KEY_PREFIX: &str = "cGlnbG9yLWdhdGV3YXk/11/";
const KEY_OWNER: &str = "piglor-gateway";
const KEY_ROLE: u8 = 11;
const ROLE_SIGNATURE_DOMAIN: &[u8] = b"pigloros/role-signature/v1";
const SIGNATURE_DOMAIN: &[u8] = b"PiglorOS.GatewayExportManifestSignature.v1\0";
const MANIFEST_DOMAIN: &[u8] = b"PiglorOS.GatewayExportManifest.v2\0";
const MEMBER_DOMAIN: &[u8] = b"PiglorOS.GatewayExportMember.v1\0";
const MEMBER_REF_DOMAIN: &[u8] = b"PiglorOS.GatewayExportMemberRef.v1\0";
const RECORD_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.v1\0";
const INPUT_DOMAIN: &[u8] = b"PiglorOS.GatewayExportReplayInput.v1\0";
const CLOSURE_DOMAIN: &[u8] = b"PiglorOS.RecordedReplayClosure.v1\0";
const PROFILE_DOMAIN: &[u8] = b"PiglorOS.ExecutionProfile.v1\0";
const BUDGET_DOMAIN: &[u8] = b"PiglorOS.ExecutionProfile.BudgetDigest.v1\0";
const NO_ROOM_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.NoScenarioRoom.v1\0";
const NO_SCHEDULER_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.NoScheduler.v1\0";
/// The one profile an export can be replayed under.
const REPLAY_PROFILE: &str = "replay-v1";
/// The closure of a record: the exported Timeline and the licence.
const CLOSURE_MEMBERS: u64 = 2;
const EXPORTED_TIMELINE_ROLE: u8 = 1;
const LICENCE_ROLE: u8 = 3;
const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_MEMBER_BYTES: u64 = 8 * 1024 * 1024;
const MAX_DATA_MEMBERS: usize = 1_023;
const MAX_BINDINGS: usize = 64;
const MAX_PROFILE_ID_BYTES: usize = 64;
/// The tag of an `events` row the actor may see.
const KEPT_ROW: u8 = 0;
const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_PLUGIN_VERSIONS: usize = 256;
/// The class code of the `EXP1` row; the manifest itself has no row.
const RECORDS_CLASS: u64 = 0;
const EVENTS_CLASS: u64 = 1;
const REVISIONS_CLASS: u64 = 2;
const ENSEMBLE_CLASS: u64 = 6;
/// The classes a request can include.
const INCLUDABLE: [u64; 3] = [EVENTS_CLASS, REVISIONS_CLASS, ENSEMBLE_CLASS];
/// The state code of a member with withheld rows.
const REDACTED_VIEWS: u64 = 1;
/// The state code of a member that has no bytes.
const EVIDENCE_MISSING: u64 = 3;
const CLAIMS: [&str; 4] = [
    "exact",
    "exact-authoritative-with-redacted-views",
    "structural-only",
    "unverifiable-artifacts-missing",
];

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

/// Why a saved export fails the check.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SubjectExportCheckError {
    /// There is no `signature.json`; an export must be signed.
    #[error("the export has no signature")]
    SignatureMissing,
    /// `signature.json` cannot be read as a signature object.
    #[error("signature.json is not a manifest signature")]
    SignatureFile,
    /// The signature names another key than the trusted one.
    #[error("the signature is not of the trusted key")]
    SignatureKey,
    /// The trusted key did not sign these manifest bytes.
    #[error("the manifest signature does not verify")]
    SignatureInvalid,
    /// Member 0 is not a consistent `EXM2` manifest.
    #[error("member 0 is not a valid export manifest")]
    Manifest,
    /// A member file cannot be read within its bound.
    #[error("member {0} cannot be read")]
    MemberUnreadable(u64),
    /// A member's bytes are not the ones the manifest lists.
    #[error("member {0} does not match the manifest")]
    MemberMismatch(u64),
    /// The members directory holds a file the manifest does not list.
    #[error("the members directory holds a file the manifest does not list")]
    UnexpectedFile,
    /// The `EXP1` member does not agree with the manifest.
    #[error("the Replay records do not agree with the manifest")]
    ReplayRecords,
}

/// The export key the caller trusts, from a source outside the export.
#[derive(Clone, Copy, Debug)]
pub struct TrustedExportKey {
    epoch: u64,
    key: VerifyingKey,
}

impl TrustedExportKey {
    /// Read the line `provision-export-signer` prints:
    /// `BASE64URL-OWNER/ROLE-CODE/EPOCH=HEX`.
    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        let (epoch_text, key_text) = line.strip_prefix(KEY_PREFIX)?.split_once('=')?;
        let epoch = epoch_text
            .parse::<u64>()
            .ok()
            .filter(|epoch| *epoch != 0 && epoch.to_string() == epoch_text)?;
        let key = VerifyingKey::from_bytes(&from_hex(key_text)?).ok()?;
        Some(Self { epoch, key })
    }
}

/// What can be said about the published result of one Replay record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectExportResult {
    /// The result digest is published, but this checker does not fold Events.
    NotRecomputed,
    /// As `NotRecomputed`, and an ancestor's member is not there to rule out a
    /// withheld inherited row.
    AncestorsNotChecked,
    /// A keyed commitment: only the Gateway that made the export can check it.
    OnlyGatewayCanCheck,
}

/// One checked Replay record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectExportRecord {
    /// The Timeline the record is about.
    pub timeline_id: [u8; 16],
    /// What the record's published result allows.
    pub result: SubjectExportResult,
}

/// A saved export whose signature and saved members passed every check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectExportReport {
    /// The export's replay claim code.
    pub replay_claim: u64,
    /// Members the manifest lists without bytes.
    pub without_bytes: Vec<u64>,
    /// Members that have bytes but were not saved, so were not checked.
    pub not_saved: Vec<u64>,
    /// The Replay records, empty when the `EXP1` member was not saved.
    pub records: Vec<SubjectExportRecord>,
}

impl SubjectExportReport {
    /// Whether every member that has bytes was checked.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.not_saved.is_empty()
    }

    /// The report as the lines a person reads.
    #[must_use]
    pub fn summary(&self) -> String {
        let claim = usize::try_from(self.replay_claim)
            .ok()
            .and_then(|code| CLAIMS.get(code));
        let mut lines = vec![
            "signature: verified".to_owned(),
            "results not re-computed".to_owned(),
            format!("replay claim: {}", claim.copied().unwrap_or("unknown")),
            format!("members without bytes: {:?}", self.without_bytes),
            format!("members not saved: {:?}", self.not_saved),
        ];
        lines.extend(self.records.iter().map(|record| {
            let timeline = u128::from_be_bytes(record.timeline_id);
            let result = match record.result {
                SubjectExportResult::NotRecomputed => "signed; results not re-computed",
                SubjectExportResult::AncestorsNotChecked => {
                    "signed; results not re-computed; ancestors not checked"
                }
                SubjectExportResult::OnlyGatewayCanCheck => {
                    "signed, but the result can only be checked by the Gateway that made it"
                }
            };
            format!("timeline {timeline:032x}: {result}")
        }));
        let verdict = if self.is_complete() {
            "all members with bytes checked"
        } else {
            "not completely checked"
        };
        lines.push(verdict.to_owned());
        lines.join("\n")
    }
}

/// A CBOR byte string of exactly `N` bytes.
struct Fixed<const N: usize>([u8; N]);

impl<const N: usize> Serialize for Fixed<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de, const N: usize> Deserialize<'de> for Fixed<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Blob::deserialize(deserializer).and_then(|blob| {
            <[u8; N]>::try_from(blob.0)
                .map(Self)
                .map_err(|_| D::Error::custom("wrong byte string length"))
        })
    }
}

/// A CBOR byte string.
struct Blob(Vec<u8>);

impl Serialize for Blob {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Blob {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Value::deserialize(deserializer).and_then(|value| {
            value
                .into_bytes()
                .map(Self)
                .map_err(|_| D::Error::custom("not a byte string"))
        })
    }
}

/// The `EXM2` array: magic, version, export ID, Principal ID, actor ID,
/// included classes, bindings, replay claim and member rows.
#[derive(Deserialize, Serialize)]
struct Manifest(
    String,
    u64,
    Fixed<16>,
    Fixed<16>,
    Fixed<16>,
    Vec<u64>,
    Vec<(String, Fixed<32>, u64)>,
    u64,
    Vec<Row>,
);

/// One `EXM2` row: class, source key, `ref`, state, claim, optionality,
/// digest, byte size, evaluator row and record digest.
#[derive(Deserialize, Serialize)]
struct Row(
    u64,
    Value,
    Fixed<32>,
    u64,
    u64,
    u64,
    Option<Fixed<32>>,
    Option<u64>,
    [u64; 5],
    Option<Fixed<32>>,
);

/// The `EXP1` shared inputs: `EPF1`, `TPS1`, continuity and licence.
type Shared = (Blob, Blob, Option<(u64, Fixed<32>)>, Blob);

/// One `EXP1` entry: Timeline, Event count, record, disclosure and expected.
type Entry = (Fixed<16>, u64, Blob, u64, Fixed<32>);

/// The `EXP1` array: magic, version, export ID, shared inputs, entries and
/// skipped Timelines.
#[derive(Deserialize, Serialize)]
struct Records(
    String,
    u64,
    Fixed<16>,
    Option<Shared>,
    Vec<Entry>,
    Vec<(Fixed<16>, u64)>,
);

/// What a check takes from a `ReproManifestV1` itself.
///
/// The evaluator and Plugin versions only the seal holds, and the Fork point
/// serves a Timeline whose member was not saved.
#[derive(Deserialize)]
struct StatedRecord {
    evaluator_digest: [u8; 32],
    plugin_versions: BTreeMap<String, String>,
    fork_cut_seq: Option<u64>,
}

/// What a record check takes from one saved `events` member.
struct EventsMember {
    /// The parent Timeline and the Fork point, or `None` for a root.
    parent: Option<([u8; 16], u64)>,
    local_head: u64,
    /// The local sequence of the first row the export withholds.
    first_withheld: Option<u64>,
}

/// The saved `events` members by `ref`, `None` for one that is not an `EXE2`.
type SavedEvents = BTreeMap<[u8; 32], Option<EventsMember>>;

/// What every record takes from the `EXP1` shared inputs.
struct ReplayInputs {
    profile_digest: [u8; 32],
    budget_digest: [u8; 32],
    policy_digest: [u8; 32],
    licence_digest: [u8; 32],
}

impl Manifest {
    /// Whether the header, every row and the replay claim agree.
    fn is_consistent(&self) -> bool {
        let Self(magic, version, export_id, .., include, bindings, claim, rows) = self;
        let weakest = rows.iter().map(|row| row.4).max().unwrap_or(0);
        let sealed = rows.last().is_some_and(|row| row.0 == RECORDS_CLASS);
        let data_rows = rows.iter().filter(|row| row.0 != RECORDS_CLASS);
        let keys: Option<Vec<_>> = data_rows.map(Row::order_key).collect();
        let ensembles = rows.iter().filter(|row| row.0 == ENSEMBLE_CLASS).count();
        let header = magic == "EXM2" && *version == 1 && *claim == weakest;
        let classes = !include.is_empty()
            && include.iter().all(|class| INCLUDABLE.contains(class))
            && is_ascending(include);
        let bound = bindings.len() <= MAX_BINDINGS
            && bindings.first().is_none_or(|binding| binding.2 != 0)
            && bindings.windows(2).all(|pair| pair[0].2 < pair[1].2)
            && bindings.iter().all(|binding| is_profile_id(&binding.0));
        let ordered = keys.is_some_and(|keys| is_ascending(&keys)) && ensembles <= 1;
        header
            && classes
            && bound
            && ordered
            && rows.len() <= MAX_DATA_MEMBERS
            && rows.iter().enumerate().all(|(position, row)| {
                let last = position + 1 == rows.len();
                // The `EXP1` member exists only in an export of Events.
                let class = if row.0 == RECORDS_CLASS {
                    EVENTS_CLASS
                } else {
                    row.0
                };
                row.is_consistent(export_id, last)
                    && include.contains(&class)
                    && (row.9.is_none() || sealed)
            })
    }
}

impl Row {
    fn is_consistent(&self, export_id: &Fixed<16>, last: bool) -> bool {
        let Self(class, source_key, reference, state, claim, optionality, ..) = self;
        let Self(.., digest, byte_size, evaluator, record_digest) = self;
        let evaluated = (*class, *evaluator, *state, *claim);
        let known = if *class == RECORDS_CLASS {
            let key = Value::Array(vec![
                Value::Bytes(export_id.0.to_vec()),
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

    /// The place of a data row: class, revision kind, ID and revision.
    ///
    /// `None` when the source key has not the shape of its class.
    fn order_key(&self) -> Option<(u64, u64, [u8; 16], u64)> {
        match (self.0, self.1.as_array()?.as_slice()) {
            (EVENTS_CLASS | ENSEMBLE_CLASS, [id]) => Some((self.0, 0, fixed(id)?, 0)),
            (REVISIONS_CLASS, [kind, id, revision]) => {
                let kind = unsigned(kind).filter(|kind| matches!(kind, 1 | 2))?;
                let revision = unsigned(revision).filter(|revision| *revision != 0)?;
                Some((self.0, kind, fixed(id)?, revision))
            }
            _ => None,
        }
    }
}

/// Whether `text` is a mode profile ID: lower-case letters, digits, hyphens.
fn is_profile_id(text: &str) -> bool {
    (1..=MAX_PROFILE_ID_BYTES).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn is_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn fixed<const N: usize>(value: &Value) -> Option<[u8; N]> {
    value.as_bytes()?.as_slice().try_into().ok()
}

fn unsigned(value: &Value) -> Option<u64> {
    value.as_integer().and_then(|item| u64::try_from(item).ok())
}

/// Check the saved export in `directory` against `trusted`.
///
/// # Errors
/// The [`SubjectExportCheckError`] of the first check that fails.
pub fn verify_saved_subject_export(
    directory: &Path,
    trusted: &TrustedExportKey,
) -> Result<SubjectExportReport, SubjectExportCheckError> {
    let signature = saved_file(&directory.join("signature.json"), MAX_SIGNATURE_BYTES)
        .map_err(|_| SubjectExportCheckError::SignatureFile)?
        .ok_or(SubjectExportCheckError::SignatureMissing)?;
    let members = directory.join("members");
    let manifest_bytes = saved_file(&members.join("0.cbor"), MAX_MANIFEST_BYTES)
        .ok()
        .flatten()
        .ok_or(SubjectExportCheckError::MemberUnreadable(0))?;
    check_signature(&signature, &manifest_bytes, trusted)?;
    let manifest = decode_canonical::<Manifest>(&manifest_bytes)
        .filter(Manifest::is_consistent)
        .ok_or(SubjectExportCheckError::Manifest)?;
    check_members(&members, &manifest)
}

fn check_signature(
    file: &[u8],
    manifest_bytes: &[u8],
    trusted: &TrustedExportKey,
) -> Result<(), SubjectExportCheckError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SignatureFile {
        algorithm: String,
        owner: String,
        role: u8,
        epoch: u64,
        public_key: String,
        signature: String,
    }
    let file: SignatureFile =
        serde_json::from_slice(file).map_err(|_| SubjectExportCheckError::SignatureFile)?;
    let named = file.algorithm == "ed25519"
        && file.owner == KEY_OWNER
        && file.role == KEY_ROLE
        && file.epoch == trusted.epoch
        && from_lower_hex(&file.public_key) == Some(trusted.key.to_bytes());
    if !named {
        return Err(SubjectExportCheckError::SignatureKey);
    }
    let signature =
        from_lower_hex::<64>(&file.signature).ok_or(SubjectExportCheckError::SignatureFile)?;
    let owner_length = u32::try_from(KEY_OWNER.len())
        .unwrap_or_default()
        .to_be_bytes();
    let message = [
        ROLE_SIGNATURE_DOMAIN,
        &owner_length,
        KEY_OWNER.as_bytes(),
        &[KEY_ROLE],
        &trusted.epoch.to_be_bytes(),
        SIGNATURE_DOMAIN,
        &digest_of(MANIFEST_DOMAIN, manifest_bytes),
    ]
    .concat();
    trusted
        .key
        .verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| SubjectExportCheckError::SignatureInvalid)
}

/// Check every member file against the manifest, then the Replay records.
fn check_members(
    members: &Path,
    manifest: &Manifest,
) -> Result<SubjectExportReport, SubjectExportCheckError> {
    let Manifest(.., claim, rows) = manifest;
    let mut report = SubjectExportReport {
        replay_claim: *claim,
        without_bytes: Vec::new(),
        not_saved: Vec::new(),
        records: Vec::new(),
    };
    let mut listed = BTreeSet::from([OsString::from("0.cbor")]);
    let mut records = None;
    let mut events = SavedEvents::new();
    for (index, row) in (1_u64..).zip(rows) {
        let Some((digest, byte_size)) = row.6.as_ref().zip(row.7) else {
            report.without_bytes.push(index);
            continue;
        };
        let name = format!("{index}.cbor");
        let saved = saved_file(&members.join(&name), MAX_MEMBER_BYTES)
            .map_err(|_| SubjectExportCheckError::MemberUnreadable(index))?;
        listed.insert(OsString::from(name));
        let Some(bytes) = saved else {
            report.not_saved.push(index);
            continue;
        };
        let matches = u64::try_from(bytes.len()) == Ok(byte_size)
            && digest.0 == digest_of(MEMBER_DOMAIN, &bytes);
        if !matches {
            return Err(SubjectExportCheckError::MemberMismatch(index));
        }
        if row.0 == EVENTS_CLASS {
            events.insert(row.2 .0, events_member(&bytes, &row.1));
        }
        if row.0 == RECORDS_CLASS {
            records = Some(bytes);
        }
    }
    if holds_unlisted_file(members, &listed) {
        return Err(SubjectExportCheckError::UnexpectedFile);
    }
    if let Some(bytes) = records {
        report.records = check_records(&bytes, manifest, &events)
            .ok_or(SubjectExportCheckError::ReplayRecords)?;
    }
    Ok(report)
}

/// The `EXE2` member of the Timeline `source_key` names.
fn events_member(member: &[u8], source_key: &Value) -> Option<EventsMember> {
    let value = decode_canonical::<Value>(member)?;
    let [magic, _, timeline, _, parent, fork_seq, head, rows] = value.as_array()?.as_slice() else {
        return None;
    };
    let named =
        magic.as_text() == Some("EXE2") && *source_key == Value::Array(vec![timeline.clone()]);
    let parent = match (parent.is_null(), fork_seq.is_null()) {
        (true, true) => None,
        (false, false) => Some((fixed(parent)?, unsigned(fork_seq)?)),
        _ => return None,
    };
    let rows = rows.as_array()?;
    let local_head = unsigned(head).filter(|head| u64::try_from(rows.len()) == Ok(*head))?;
    let kept = Value::from(KEPT_ROW);
    let first_withheld = (1_u64..)
        .zip(rows)
        .find(|(_, row)| row.as_array().and_then(|fields| fields.first()) != Some(&kept))
        .map(|(local_seq, _)| local_seq);
    named.then_some(EventsMember {
        parent,
        local_head,
        first_withheld,
    })
}

/// Whether every ancestor of `member` is saved, or `None` when one refutes a
/// plain result.
///
/// An ancestor must have an `events` row, and no row inherited from a saved one
/// may be withheld.
fn ancestors_checked(member: &EventsMember, rows: &[Row], events: &SavedEvents) -> Option<bool> {
    let mut current = member;
    let mut inherited_to = u64::MAX;
    let mut passed = BTreeSet::new();
    while let Some((parent, fork_seq)) = current.parent {
        inherited_to = inherited_to.min(fork_seq);
        let row = events_row(rows, &parent).filter(|_| passed.insert(parent))?;
        let Some(saved) = events.get(&row.2 .0) else {
            return Some(false);
        };
        current = saved.as_ref()?;
        let start = current.parent.map_or(0, |(_, fork_seq)| fork_seq);
        let withheld = current
            .first_withheld
            .is_some_and(|local_seq| start.saturating_add(local_seq) <= inherited_to);
        if withheld {
            return None;
        }
    }
    Some(true)
}

/// The `events` row of one Timeline.
fn events_row<'rows>(rows: &'rows [Row], timeline: &[u8; 16]) -> Option<&'rows Row> {
    let source_key = Value::Array(vec![Value::Bytes(timeline.to_vec())]);
    rows.iter()
        .find(|row| row.0 == EVENTS_CLASS && row.1 == source_key)
}

/// The records of `EXP1`, one for every row that has a record digest.
///
/// A skipped Timeline has bytes now and no record.
fn check_records(
    bytes: &[u8],
    manifest: &Manifest,
    events: &SavedEvents,
) -> Option<Vec<SubjectExportRecord>> {
    let Records(magic, version, export_id, shared, entries, skipped) = decode_canonical(bytes)?;
    let Manifest(_, _, manifest_export_id, .., rows) = manifest;
    let inputs = match &shared {
        Some(shared) => Some(replay_inputs(shared)?),
        None => None,
    };
    let recorded = rows.iter().filter(|row| row.9.is_some()).count();
    let entry_ids: Vec<_> = entries.iter().map(|entry| entry.0 .0).collect();
    let skip_ids: Vec<_> = skipped.iter().map(|skip| skip.0 .0).collect();
    let skips_hold = skipped.iter().all(|(timeline, reason)| {
        matches!(reason, 1 | 2)
            && events_row(rows, &timeline.0).is_some_and(|row| row.6.is_some() && row.9.is_none())
    });
    let header = magic == "EXP1" && version == 1 && export_id.0 == manifest_export_id.0;
    let listed = is_ascending(&entry_ids) && is_ascending(&skip_ids);
    let erased = inputs.is_none() && !skipped.is_empty();
    if !(header && listed && skips_hold && !erased && entries.len() == recorded) {
        return None;
    }
    entries
        .iter()
        .map(|entry| check_record(entry, inputs.as_ref()?, rows, events))
        .collect()
}

/// What the shared inputs give every record.
///
/// The licence is not empty and the `EPF1` is the Replay profile with its own
/// digest.
fn replay_inputs((epf1, tps1, _, licence): &Shared) -> Option<ReplayInputs> {
    let value = decode_canonical::<Value>(&epf1.0)?;
    let (embedded, unsigned_fields) = value.as_array()?.split_last()?;
    let profile_digest = digest_of(PROFILE_DOMAIN, &encode(&unsigned_fields));
    let head = [
        Value::from("EPF1"),
        Value::from(1_u8),
        Value::from(REPLAY_PROFILE),
    ];
    let holds = unsigned_fields.len() == 16
        && unsigned_fields[..3] == head
        && *embedded == Value::from(profile_digest.to_vec())
        && !licence.0.is_empty();
    holds.then(|| ReplayInputs {
        profile_digest,
        budget_digest: digest_of(BUDGET_DOMAIN, &encode(&unsigned_fields[12])),
        policy_digest: *blake3::hash(&tps1.0).as_bytes(),
        licence_digest: *blake3::hash(&licence.0).as_bytes(),
    })
}

fn check_record(
    entry: &Entry,
    inputs: &ReplayInputs,
    rows: &[Row],
    events: &SavedEvents,
) -> Option<SubjectExportRecord> {
    let (timeline, event_count, record_bytes, disclosure, _) = entry;
    let row = events_row(rows, &timeline.0)?;
    let member_digest = row.6.as_ref()?.0;
    let record_digest = row.9.as_ref()?.0;
    let bytes = &record_bytes.0;
    let stated: StatedRecord = ciborium::from_reader(bytes.as_slice()).ok()?;
    let member = match events.get(&row.2 .0) {
        Some(saved) => Some(saved.as_ref()?),
        None => None,
    };
    let fork_seq = member.map_or(stated.fork_cut_seq, |member| {
        member.parent.map(|(_, fork_seq)| fork_seq)
    });
    // The record covers the inherited Events and the member's own.
    let counted = member.is_none_or(|member| {
        fork_seq.unwrap_or(0).checked_add(member.local_head) == Some(*event_count)
    });
    // A member with withheld rows never publishes a plain result.
    let (result, claim) = match disclosure {
        0 if row.3 != REDACTED_VIEWS => {
            let checked = match member {
                Some(member) => ancestors_checked(member, rows, events)?,
                None => false,
            };
            let result = if checked {
                SubjectExportResult::NotRecomputed
            } else {
                SubjectExportResult::AncestorsNotChecked
            };
            (result, "exact")
        }
        1 => (
            SubjectExportResult::OnlyGatewayCanCheck,
            "exact_authoritative_with_redacted_views",
        ),
        _ => return None,
    };
    let replayed = encode(&(Fixed(timeline.0), event_count, Fixed(member_digest)));
    let closure = [
        &CLOSURE_MEMBERS.to_be_bytes()[..],
        &[EXPORTED_TIMELINE_ROLE],
        &member_digest,
        &[LICENCE_ROLE],
        &inputs.licence_digest,
    ]
    .concat();
    let plugins = stated
        .plugin_versions
        .iter()
        .map(|(name, version)| (name.as_str(), Value::from(version.as_str())))
        .collect();
    let expected = canonical_map(vec![
        ("format_version", Value::from(1_u8)),
        ("input_digest", integers(digest_of(INPUT_DOMAIN, &replayed))),
        ("execution_mode", Value::from("replay")),
        ("fork_cut_seq", fork_seq.map_or(Value::Null, Value::from)),
        ("seed", Value::from(0_u8)),
        ("resource_limit", Value::from((*event_count).max(1))),
        ("network_enabled", Value::from(false)),
        ("reproducibility_class", Value::from("recorded_replay")),
        ("execution_profile", Value::from(REPLAY_PROFILE)),
        ("execution_profile_digest", integers(inputs.profile_digest)),
        (
            "trust_policy_snapshot_digest",
            integers(inputs.policy_digest),
        ),
        (
            "artifact_closure_digest",
            integers(digest_of(CLOSURE_DOMAIN, &closure)),
        ),
        ("evaluator_digest", integers(stated.evaluator_digest)),
        ("replay_claim", Value::from(claim)),
        ("plugin_versions", canonical_map(plugins)),
        (
            "scenario_room_digest",
            integers(digest_of(NO_ROOM_DOMAIN, &[])),
        ),
        (
            "scheduler_digest",
            integers(digest_of(NO_SCHEDULER_DOMAIN, &[])),
        ),
        ("budget_digest", integers(inputs.budget_digest)),
    ]);
    let agrees = counted
        && bytes.len() <= MAX_RECORD_BYTES
        && stated.plugin_versions.len() <= MAX_PLUGIN_VERSIONS
        && record_digest == digest_of(RECORD_DOMAIN, bytes)
        && *bytes == encode(&expected);
    agrees.then_some(SubjectExportRecord {
        timeline_id: timeline.0,
        result,
    })
}

/// A map with text keys in deterministic order: shorter keys first.
fn canonical_map(mut fields: Vec<(&str, Value)>) -> Value {
    fields.sort_unstable_by_key(|(key, _)| (key.len(), *key));
    let pairs = fields
        .into_iter()
        .map(|(key, value)| (Value::from(key), value));
    Value::Map(pairs.collect())
}

/// A digest as a `ReproManifestV1` holds it: an array of integers.
fn integers(digest: [u8; 32]) -> Value {
    Value::Array(digest.into_iter().map(Value::from).collect())
}

/// The bytes of a saved file, or `None` when there is no file.
fn saved_file(path: &Path, maximum: u64) -> Result<Option<Vec<u8>>, BoundedInputError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => read_bounded(path, maximum).map(Some),
    }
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

/// A value whose deterministic CBOR is exactly `bytes`.
fn decode_canonical<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    ciborium::from_reader::<T, _>(bytes)
        .ok()
        .filter(|value| encode(value) == bytes)
}

/// The deterministic CBOR of `value`; writing to memory cannot fail, and a
/// partial encoding would match no digest.
fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    drop(ciborium::into_writer(value, &mut bytes));
    bytes
}

fn digest_of(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

/// Hexadecimal as a signature object writes it, in lowercase.
fn from_lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    from_hex(text).filter(|_| text == text.to_ascii_lowercase())
}

fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text
        .chars()
        .map(|digit| digit.to_digit(16).and_then(|v| u8::try_from(v).ok()))
        .collect::<Option<Vec<u8>>>()
        .filter(|digits| digits.len() == 2 * N)?;
    let bytes: Vec<u8> = digits
        .chunks_exact(2)
        .map(|pair| pair[0] * 16 + pair[1])
        .collect();
    bytes.try_into().ok()
}

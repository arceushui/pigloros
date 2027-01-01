//! Offline check of a saved Subject Export, without a Gateway, network or
//! credential.
//!
//! A large export is a series of volumes. A saved volume is a directory holding
//! `signature.json`, the `manifest_signature` object of the export page, and
//! `members/<index>.cbor`, the exact bytes of every member that has bytes.
//! The check verifies the signature of the `EXM3` manifest with a key the
//! caller trusts, every member against its manifest digest, the parts of every
//! Timeline, and every Replay record of the `EXP1` member. Given every volume,
//! it also checks that they are one whole series.
//!
//! It folds no Events, so results are not re-computed and it never says that a
//! published result is correct.
//! The layouts are implemented here from the published formats; no `PiglorOS`
//! implementation crate is used.

mod manifest;
mod replay;
mod series;
mod volume;

use std::fs;
use std::io;
use std::path::Path;

use ciborium::value::Value;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::bounded_input::{read_bounded, BoundedInputError};
use replay::{check_records, Scope};
use volume::{Timelines, Volume};

pub use series::verify_saved_subject_export_series;

/// The `owner/role/` part of an export key line: `piglor-gateway` and role 11.
const KEY_PREFIX: &str = "cGlnbG9yLWdhdGV3YXk/11/";
const KEY_OWNER: &str = "piglor-gateway";
const KEY_ROLE: u8 = 11;
const ROLE_SIGNATURE_DOMAIN: &[u8] = b"pigloros/role-signature/v1";
const SIGNATURE_DOMAIN: &[u8] = b"PiglorOS.GatewayExportManifestSignature.v1\0";
const MANIFEST_DOMAIN: &[u8] = b"PiglorOS.GatewayExportManifest.v3\0";
const CLAIMS: [&str; 4] = [
    "exact",
    "exact-authoritative-with-redacted-views",
    "structural-only",
    "unverifiable-artifacts-missing",
];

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
    /// Member 0 is not a consistent `EXM3` manifest.
    #[error("member 0 is not a valid export manifest")]
    Manifest,
    /// A member file cannot be read within its bound.
    #[error("member {0} cannot be read")]
    MemberUnreadable(u64),
    /// A member's bytes are not the ones the manifest lists.
    #[error("member {0} does not match the manifest")]
    MemberMismatch(u64),
    /// A part does not fit the other parts and positions of its Timeline.
    #[error("member {0} is not a part that fits its Timeline")]
    TimelinePart(u64),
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

    /// The signing epoch of the key.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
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

/// A saved volume whose signature and saved members passed every check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectExportReport {
    /// The number of the volume in its series, from 1.
    pub volume: u64,
    /// Whether the volume is its whole series.
    pub whole: bool,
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

    /// The line that names the volume and what it is part of.
    fn volume_line(&self) -> String {
        let series = if self.whole {
            "the whole series"
        } else {
            "of a series"
        };
        format!("volume: {}, {series}", self.volume)
    }

    /// The report as the lines a person reads.
    #[must_use]
    pub fn summary(&self) -> String {
        let claim = usize::try_from(self.replay_claim)
            .ok()
            .and_then(|code| CLAIMS.get(code));
        let mut lines = vec![
            "signature: verified".to_owned(),
            self.volume_line(),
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

/// A field by which a volume links to its series.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectExportSeriesField {
    /// The series ID is not the export ID of volume 1.
    SeriesId,
    /// The previous export ID is not the one of the volume before.
    PreviousExportId,
    /// The start is not the next position of the volume before.
    Start,
    /// Another Principal than volume 1.
    Principal,
    /// Another actor than volume 1.
    Actor,
    /// Other included classes than volume 1.
    Include,
}

/// Why the saved volumes are not one whole series.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SubjectExportSeriesGap {
    /// The volume of this number is not there.
    #[error("volume {0} is missing")]
    Volume(u64),
    /// The volume of this number does not link to the series.
    #[error("volume {0} does not link to the series: {1:?}")]
    Link(u64, SubjectExportSeriesField),
    /// The parts of a Timeline do not carry on into the volume of this number.
    #[error("the parts of a Timeline do not carry on into volume {0}")]
    Timeline(u64),
}

/// The first volume that fails a check of its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("volume directory {directory}: {error}")]
pub struct SubjectExportSeriesError {
    /// The place of the directory among those given, from 0.
    pub directory: usize,
    /// The check it fails.
    pub error: SubjectExportCheckError,
}

/// What can be said about a whole series.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectExportSeriesVerdict {
    /// Every volume and every member was checked.
    Complete,
    /// As `Complete`, but some members are listed without bytes.
    CompleteWithoutBytes,
    /// A volume or a saved member is missing, or a link does not match.
    NotComplete,
}

/// Saved volumes whose signatures and saved members passed every check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectExportSeriesReport {
    /// The volumes, ascending by their signed number.
    pub volumes: Vec<SubjectExportReport>,
    /// Why they are not one whole series.
    pub gap: Option<SubjectExportSeriesGap>,
}

impl SubjectExportSeriesReport {
    /// What can be said about the series.
    #[must_use]
    pub fn verdict(&self) -> SubjectExportSeriesVerdict {
        let checked = self.volumes.iter().all(SubjectExportReport::is_complete);
        if self.gap.is_some() || !checked {
            SubjectExportSeriesVerdict::NotComplete
        } else if self.listed_without_bytes().is_empty() {
            SubjectExportSeriesVerdict::Complete
        } else {
            SubjectExportSeriesVerdict::CompleteWithoutBytes
        }
    }

    /// The report as the lines a person reads.
    #[must_use]
    pub fn summary(&self) -> String {
        let volumes = self.volumes.iter();
        let mut lines: Vec<String> = volumes.map(SubjectExportReport::summary).collect();
        lines.extend(self.gap.map(|gap| gap.to_string()));
        let verdict = match self.verdict() {
            SubjectExportSeriesVerdict::Complete => "series: complete".to_owned(),
            SubjectExportSeriesVerdict::CompleteWithoutBytes => format!(
                "series: complete, with members without bytes: {}",
                self.listed_without_bytes()
            ),
            SubjectExportSeriesVerdict::NotComplete => "series: not complete".to_owned(),
        };
        lines.push(verdict);
        lines.join("\n")
    }

    fn listed_without_bytes(&self) -> String {
        let listed: Vec<String> = self
            .volumes
            .iter()
            .flat_map(|volume| {
                volume
                    .without_bytes
                    .iter()
                    .map(|member| format!("volume {} member {member}", volume.volume))
            })
            .collect();
        listed.join(", ")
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

fn is_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn fixed<const N: usize>(value: &Value) -> Option<[u8; N]> {
    value.as_bytes()?.as_slice().try_into().ok()
}

fn unsigned(value: &Value) -> Option<u64> {
    value.as_integer().and_then(|item| u64::try_from(item).ok())
}

/// Check the saved volume in `directory` against `trusted`, on its own.
///
/// # Errors
/// The [`SubjectExportCheckError`] of the first check that fails.
pub fn verify_saved_subject_export(
    directory: &Path,
    trusted: &TrustedExportKey,
) -> Result<SubjectExportReport, SubjectExportCheckError> {
    let volume = Volume::read(directory, std::slice::from_ref(trusted))?;
    volume_report(&volume, &volume.timelines)
}

/// The report of a read volume, with its Replay records checked against the
/// `timelines` of the volume or of its whole series.
fn volume_report(
    volume: &Volume,
    timelines: &Timelines,
) -> Result<SubjectExportReport, SubjectExportCheckError> {
    let manifest = &volume.manifest;
    let scope = Scope {
        manifest,
        timelines,
    };
    let records = match &volume.records {
        Some(bytes) => {
            check_records(bytes, &scope).ok_or(SubjectExportCheckError::ReplayRecords)?
        }
        None => Vec::new(),
    };
    Ok(SubjectExportReport {
        volume: manifest.volume,
        whole: manifest.is_whole(),
        replay_claim: manifest.replay_claim,
        without_bytes: volume.without_bytes.clone(),
        not_saved: volume.not_saved.clone(),
        records,
    })
}

fn check_signature(
    file: &[u8],
    manifest_bytes: &[u8],
    trusted: &[TrustedExportKey],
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
    let trusted = trusted
        .iter()
        .find(|trusted| {
            file.algorithm == "ed25519"
                && file.owner == KEY_OWNER
                && file.role == KEY_ROLE
                && file.epoch == trusted.epoch
                && from_lower_hex(&file.public_key) == Some(trusted.key.to_bytes())
        })
        .ok_or(SubjectExportCheckError::SignatureKey)?;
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

/// The bytes of a saved file, or `None` when there is no file.
fn saved_file(path: &Path, maximum: u64) -> Result<Option<Vec<u8>>, BoundedInputError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => read_bounded(path, maximum).map(Some),
    }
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

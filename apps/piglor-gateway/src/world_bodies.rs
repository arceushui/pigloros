//! `piglor-gateway provision-world-bodies`: the operator-configured world
//! bodies of a store, and the start-up read that serves them.
//!
//! The command runs under its systemd unit as an offline writer: it holds the
//! store's shared mode lock and attaches to the store's binding, never
//! binding it. Its one credential, [`WORLD_BODIES_CREDENTIAL_NAME`], is a
//! closed TOML document of 1 to [`MAX_WORLD_BODIES`] distinct canonical
//! upper-case ULIDs:
//!
//! ```toml
//! schema_version = 1
//! bodies = ["01JC0GATEWAYQ0CA1B0DY00001", "01JC0GATEWAYQ0CA1B0DY00002"]
//! ```
//!
//! Each run opens the host Timeline `world-bodies` (a root with no owner,
//! which no client route reaches) and appends one
//! [`WORLD_BODIES_EVENT_TYPE_V1`] Event whose payload is the deterministic
//! CBOR record `["WBD1", 1, [sorted ULID text, ...]]`. Opening the Timeline
//! publishes a new inventory generation even when it exists, so every run
//! invalidates the outstanding Event cursors.
//!
//! `serve` reads the latest record at start-up (`recorded_world_bodies`) and
//! per-request for `GET /v1/authoring-context`: a store with no record has no
//! bodies, and a record that does not decode to its own canonical bytes fails
//! closed.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::{collections::BTreeSet, io};

use pos_core::{
    store::{EventReadBounds, SeqRange},
    world_bodies_timeline, CanonicalBytes, EntityId, ErasureHostErrorV1, Event, EventDraft, Kind,
};
#[cfg(target_os = "linux")]
use pos_local_erasure_loader::{
    LocalErasureRecoveryV1, LocalErasureTrustSourceV1, MAX_WORLD_BODIES_CREDENTIAL_BYTES,
    WORLD_BODIES_CREDENTIAL_NAME,
};
use pos_runtime::ErasureExecutionHostV1;
#[cfg(target_os = "linux")]
use pos_store::StoreConfig;
use serde::Deserialize;
use thiserror::Error;
use ulid::Ulid;
#[cfg(target_os = "linux")]
use zeroize::Zeroizing;

use crate::{startup::erasure_host_failure, MAX_EVENTS_PER_TIMELINE};

/// The name the `world-bodies` Timeline is opened with; it is never looked up
/// by this name.
pub(crate) const WORLD_BODIES_TIMELINE_NAME: &str = "world-bodies";
/// The Event type of a world-bodies record, whose payload is `WBD1`.
pub const WORLD_BODIES_EVENT_TYPE_V1: &str = "gateway.world-bodies.v1";
/// The most bodies one document or record holds.
pub const MAX_WORLD_BODIES: usize = 256;
/// The only `schema_version` of the document.
const DOCUMENT_SCHEMA_VERSION: u64 = 1;
/// The magic text of a `WBD1` record.
const RECORD_MAGIC: &str = "WBD1";
/// The only version of a `WBD1` record.
const RECORD_VERSION: u64 = 1;
/// The largest `WBD1` payload: the array of 3, the magic, the version, the
/// array header of 256 texts and the 256 texts of 26 bytes with a two-byte
/// head each.
const MAX_RECORD_BYTES: usize = 1 + 5 + 1 + 3 + MAX_WORLD_BODIES * 28;
/// The most Events the start-up read scans.
const MAX_SCANNED_EVENTS: usize = 10_000;

/// Closed world-bodies failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum WorldBodiesErrorV1 {
    /// The provisioning document is malformed or names no valid body list.
    #[error("world bodies document is invalid")]
    Document,
    /// The recorded world bodies do not decode to their own canonical bytes.
    #[error("recorded world bodies are invalid")]
    Record,
    /// The `world-bodies` Timeline holds its ceiling of Events.
    #[error("the world-bodies Timeline is full")]
    Full,
}

/// The operator's document, before its bodies are checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorldBodiesDocumentV1 {
    schema_version: u64,
    bodies: Vec<String>,
}

/// The ULID `text` names, when `text` is its canonical upper-case form.
fn canonical_ulid(text: &str) -> Option<Ulid> {
    Ulid::from_string(text)
        .ok()
        .filter(|ulid| ulid.to_string() == text)
}

/// The bodies `texts` name, sorted, when they are 1 to
/// [`MAX_WORLD_BODIES`] distinct canonical ULIDs.
fn canonical_bodies(texts: &[String]) -> Option<Vec<EntityId>> {
    let ids = texts
        .iter()
        .map(|text| canonical_ulid(text))
        .collect::<Option<BTreeSet<Ulid>>>()?;
    (ids.len() == texts.len() && (1..=MAX_WORLD_BODIES).contains(&ids.len()))
        .then(|| ids.into_iter().map(EntityId::from_ulid).collect())
}

/// The sorted bodies of the operator's TOML `text`.
///
/// # Errors
/// Returns [`WorldBodiesErrorV1::Document`] for malformed TOML, an unknown or
/// missing member, a `schema_version` other than 1, or a body list that is
/// not 1 to 256 distinct canonical upper-case ULIDs.
pub fn parse_world_bodies_document(text: &str) -> Result<Vec<EntityId>, WorldBodiesErrorV1> {
    toml::from_str::<WorldBodiesDocumentV1>(text)
        .ok()
        .filter(|document| document.schema_version == DOCUMENT_SCHEMA_VERSION)
        .and_then(|document| canonical_bodies(&document.bodies))
        .ok_or(WorldBodiesErrorV1::Document)
}

/// The deterministic CBOR `WBD1` payload of `bodies`, which must be sorted.
pub(crate) fn encode_world_bodies(bodies: &[EntityId]) -> Vec<u8> {
    let texts = bodies
        .iter()
        .map(|body| body.inner().to_string())
        .collect::<Vec<_>>();
    let mut bytes = Vec::new();
    drop(ciborium::into_writer(
        &(RECORD_MAGIC, RECORD_VERSION, texts),
        &mut bytes,
    ));
    bytes
}

/// The bodies of a `WBD1` `payload`.
///
/// # Errors
/// Returns [`WorldBodiesErrorV1::Record`] unless `payload` is exactly the
/// canonical encoding of 1 to 256 sorted, distinct bodies.
pub(crate) fn decode_world_bodies(payload: &[u8]) -> Result<Vec<EntityId>, WorldBodiesErrorV1> {
    ciborium::from_reader::<(String, u64, Vec<String>), _>(payload)
        .ok()
        .and_then(|(_, _, texts)| canonical_bodies(&texts))
        .filter(|bodies| encode_world_bodies(bodies) == payload)
        .ok_or(WorldBodiesErrorV1::Record)
}

/// The read bounds of the `world-bodies` Timeline.
const fn read_bounds() -> EventReadBounds {
    EventReadBounds::new(
        MAX_RECORD_BYTES,
        WORLD_BODIES_EVENT_TYPE_V1.len(),
        0,
        MAX_SCANNED_EVENTS,
    )
}

/// The Events of the `world-bodies` Timeline; a store that does not record it
/// holds none.
fn recorded_events(host: &mut ErasureExecutionHostV1) -> Result<Vec<Event>, ErasureHostErrorV1> {
    let timeline = world_bodies_timeline();
    let recorded = host
        .command_sender()
        .and_then(|mut commands| commands.records_timeline(timeline))?;
    if recorded {
        host.read_sender()
            .and_then(|mut reads| reads.read_bounded(timeline, SeqRange::all(), read_bounds()))
    } else {
        Ok(Vec::new())
    }
}

/// The Events of the `world-bodies` Timeline read through an already-fenced
/// host read sender; a store that does not record it holds none.
pub(crate) fn recorded_events_on_sender(
    reads: &mut pos_runtime::ErasureReadSenderV1<'_>,
) -> Result<Vec<Event>, ErasureHostErrorV1> {
    let timeline = world_bodies_timeline();
    reads.timelines().and_then(|timelines| {
        if timelines.iter().any(|recorded| recorded.id() == timeline) {
            reads.read_bounded(timeline, SeqRange::all(), read_bounds())
        } else {
            Ok(Vec::new())
        }
    })
}

/// The Logical Head sequence and bodies of the last of `events`, `(0, [])`
/// when there is no Event.
pub(crate) fn latest_bodies_with_head(
    events: &[Event],
) -> Result<(u64, Vec<EntityId>), WorldBodiesErrorV1> {
    match events.last() {
        None => Ok((0, Vec::new())),
        Some(event) if event.event_type.as_str() == WORLD_BODIES_EVENT_TYPE_V1 => {
            decode_world_bodies(event.payload.as_slice()).map(|bodies| (event.seq.as_u64(), bodies))
        }
        Some(_) => Err(WorldBodiesErrorV1::Record),
    }
}

/// The world bodies the store of `host` records: those of the latest record,
/// none when it records none.
///
/// # Errors
/// Returns an error when the host cannot read the Timeline, or the latest
/// record is not a canonical `WBD1` record.
pub(crate) fn recorded_world_bodies(
    host: &mut ErasureExecutionHostV1,
) -> io::Result<Vec<EntityId>> {
    recorded_events(host)
        .map_err(erasure_host_failure)
        .and_then(|events| latest_bodies_with_head(&events).map_err(io::Error::other))
        .map(|(_, bodies)| bodies)
}

/// Open the `world-bodies` Timeline and append the record of `bodies` to it
/// under the Event ceiling.
fn append_record(host: &mut ErasureExecutionHostV1, bodies: &[EntityId]) -> io::Result<()> {
    let timeline = world_bodies_timeline();
    let draft = EventDraft::new(
        EntityId::from_ulid(timeline.inner()),
        Kind::new(WORLD_BODIES_EVENT_TYPE_V1),
        CanonicalBytes::from_vec(encode_world_bodies(bodies)),
    );
    host.command_sender()
        .and_then(|mut commands| {
            commands
                .open_root_timeline(timeline, WORLD_BODIES_TIMELINE_NAME)
                .and_then(|_| commands.append_bounded(timeline, &[draft], MAX_EVENTS_PER_TIMELINE))
        })
        .map_err(erasure_host_failure)
        .and_then(|appended| {
            appended
                .map(drop)
                .ok_or_else(|| io::Error::other(WorldBodiesErrorV1::Full))
        })
}

/// Record the world bodies of the document `text` in the store `host` owns,
/// as an offline writer.
///
/// The document is checked and the store's binding is attached before
/// anything is written; a full `world-bodies` Timeline is refused.
///
/// # Errors
/// Returns an error when the document is invalid, the store is unbound or
/// bound to another host, the Timeline is full, or the store cannot commit.
pub fn provision_world_bodies_on_host(
    host: &mut ErasureExecutionHostV1,
    text: &str,
) -> io::Result<()> {
    parse_world_bodies_document(text)
        .map_err(io::Error::other)
        .and_then(|bodies| {
            crate::mode_profile::attach_offline_writer_v1(host.gateway_mode_binding())
                .map_err(io::Error::other)
                .and_then(|_| append_record(host, &bodies))
        })
}

/// The store `sqlite_path` opened with the credential directory the store
/// requires, and the bytes of the document its one credential holds.
#[cfg(target_os = "linux")]
fn open_with_document(
    sqlite_path: &str,
    credential_directory: &Path,
) -> io::Result<(ErasureExecutionHostV1, Zeroizing<Vec<u8>>)> {
    LocalErasureRecoveryV1::open_host_with_credential(
        StoreConfig::Sqlite {
            path: sqlite_path.to_owned(),
        },
        &LocalErasureTrustSourceV1::deployment(Some(credential_directory.to_path_buf())),
        WORLD_BODIES_CREDENTIAL_NAME,
        MAX_WORLD_BODIES_CREDENTIAL_BYTES,
    )
    .map_err(io::Error::other)
}

/// Record the world bodies of the systemd credential in
/// `credential_directory` in the `SQLite` store at `sqlite_path`.
///
/// The directory must hold exactly [`WORLD_BODIES_CREDENTIAL_NAME`], and the
/// three trust credentials too when the store records an erasure store
/// identity. The store opens through the key-less recovery, so the command
/// also works once erasure requests exist.
///
/// # Errors
/// Returns an error when the shared mode lock is unavailable, the
/// credentials are unavailable or invalid, or
/// [`provision_world_bodies_on_host`] refuses.
#[cfg(target_os = "linux")]
pub fn provision_world_bodies_from_credentials(
    sqlite_path: &str,
    credential_directory: &Path,
) -> io::Result<()> {
    crate::mode_profile::GatewayModeStoreLockV1::shared(sqlite_path)
        .map_err(io::Error::other)
        .and_then(|lock| {
            let provisioned = open_with_document(sqlite_path, credential_directory).and_then(
                |(mut host, bytes)| {
                    std::str::from_utf8(&bytes)
                        .map_err(io::Error::other)
                        .and_then(|text| provision_world_bodies_on_host(&mut host, text))
                },
            );
            drop(lock);
            provisioned
        })
}

// Public so the Fork-admission composition test writes a raw record.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;

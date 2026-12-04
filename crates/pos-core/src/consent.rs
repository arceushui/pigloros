//! Consent, revocation, and key-lifecycle CBOR codecs.
//!
//! Owns event types `"consent.granted.v1"` and `"consent.revoked.v1"`.
//! These event types are **Gateway-only**; no Plugin may
//! propose or observe consent events directly.

use std::{
    collections::HashMap,
    io::Cursor,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use ciborium::Value;

use crate::{
    consent_authority::{ConsentAuthorityOriginV1, ConsentAuthorityStateV1, QuarantineLatch},
    consent_policy::ConsentGrantPolicyV1,
    erasure::ErasureReplayClaimV1,
    event::{CanonicalBytes, Kind},
    ids::{EntityId, TimelineId},
};

/// Versioned event type for consent grants.
pub const EVENT_TYPE_CONSENT_GRANTED_V1: &str = "consent.granted.v1";

/// Versioned event type for consent revocations.
pub const EVENT_TYPE_CONSENT_REVOKED_V1: &str = "consent.revoked.v1";

/// Host-owned lifecycle marker used when a non-Gateway host closes consent.
pub const HOST_CONSENT_CLOSED_EVENT_TYPE: &str = "experiment.lifecycle.consent-closed.v1";

/// Returns whether an event type is reserved to the Gateway consent host.
#[must_use]
pub fn is_consent_event_type(event_type: &Kind) -> bool {
    event_type.as_str().starts_with("consent.")
}

// magic ASCII "CGV1" = h'43475631'
const MAGIC_CGV1: [u8; 4] = *b"CGV1";
// magic ASCII "CRV1" = h'43525631'
const MAGIC_CRV1: [u8; 4] = *b"CRV1";
const VERSION_V1: u8 = 1;

/// Maximum UTF-8 bytes for the `purpose` field in `ConsentGrantedV1`.
pub const MAX_PURPOSE_BYTES: usize = 128;

/// Modality bitmask: location data.
pub const MODALITY_LOCATION: u8 = 0x01;
/// Modality bitmask: persona model.
pub const MODALITY_PERSONA: u8 = 0x02;
/// Modality bitmask: model fitting.
pub const MODALITY_MODEL_FIT: u8 = 0x04;
/// Modality bitmask: export permission.
pub const MODALITY_EXPORT: u8 = 0x08;

/// Maximum durable consent events accepted by one authority recovery pass.
pub const MAX_CONSENT_HISTORY_EVENTS: usize = 10_000;

/// Errors returned by consent CBOR codec operations.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConsentCodecError {
    #[error("wrong magic bytes")]
    WrongMagic,
    #[error("wrong schema version")]
    WrongVersion,
    #[error("wrong CBOR array length")]
    WrongArrayLength,
    #[error("wrong field type")]
    WrongFieldType,
    #[error("purpose string too long: {size} bytes (max {MAX_PURPOSE_BYTES})")]
    PurposeTooLong { size: usize },
    #[error("trailing bytes after CBOR item")]
    TrailingBytes,
    #[error("CBOR decode error")]
    CborError,
    #[error("non-canonical CBOR encoding")]
    NonCanonicalEncoding,
    #[error("field value is outside the V1 contract")]
    FieldOutOfBounds,
    #[error("consent revocation has no matching durable grant")]
    UnmatchedRevocation,
    #[error("consent history has too many events: {count} (max {MAX_CONSENT_HISTORY_EVENTS})")]
    HistoryTooLong { count: usize },
    #[error("consent event coordinates do not match the durable payload")]
    HistoryCoordinateMismatch,
    #[error("consent authority quarantined")]
    Quarantined,
}

/// Errors returned by `ConsentGate::check_consent`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConsentError {
    #[error("no active consent grant for this subject and event type")]
    NoConsent,
    #[error("consent has been revoked (fence_seq exceeded)")]
    Revoked,
    #[error("consent authority quarantined")]
    Quarantined,
    #[error("consent grant has expired")]
    Expired,
    #[error("consent grant does not cover the requested event modality")]
    ModalityNotGranted,
    #[error("consent grant does not permit export")]
    ExportNotPermitted,
    #[error("consent grant does not permit Timeline forks")]
    ForkNotPermitted,
    #[error("consent grant does not permit the requested geographic resolution")]
    GeoResolutionNotPermitted,
    #[error("consent grant does not permit the requested retention period")]
    RetentionNotPermitted,
    /// `consent.*` event types are Gateway-only.
    #[error("consent.* event types are Gateway-only and cannot be accessed by plugins")]
    ConsentEventsForbidden,
}

#[must_use]
pub fn required_modality_for_event(event_type: &Kind) -> u8 {
    let event_type = event_type.as_str();
    if event_type.starts_with("geo.") || event_type.starts_with("location.") {
        MODALITY_LOCATION
    } else if event_type.starts_with("persona.") {
        MODALITY_PERSONA
    } else if event_type.starts_with("model.") {
        MODALITY_MODEL_FIT
    } else if event_type.starts_with("export.") {
        MODALITY_EXPORT
    } else {
        0
    }
}

/// Returns whether an Event type needs a subject's consent before a caller
/// may write or observe it: a type with a consent modality, a Timeline Fork
/// request or a retention record.
///
/// This is the one shared predicate for consent-sensitive Event types. The
/// Gateway-only `consent.*` types are reserved separately by
/// [`is_consent_event_type`].
#[must_use]
pub fn is_consent_sensitive_event_type(event_type: &Kind) -> bool {
    required_modality_for_event(event_type) != 0
        || event_type.as_str().starts_with("timeline.fork.")
        || event_type.as_str().starts_with("retention.")
}

/// Returns whether an Event type is controlled by its subject.
///
/// A subject-controlled type is consent-sensitive
/// ([`is_consent_sensitive_event_type`]) or a Gateway-owned `consent.*` type
/// ([`is_consent_event_type`]). The Gateway's Event-read filter and the
/// runtime's Driver visibility share this one predicate.
#[must_use]
pub fn is_subject_controlled_event_type(event_type: &Kind) -> bool {
    is_consent_sensitive_event_type(event_type) || is_consent_event_type(event_type)
}

fn cbor_bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn cbor_u8(v: u8) -> Value {
    Value::Integer(ciborium::value::Integer::from(v))
}

fn cbor_u16(v: u16) -> Value {
    Value::Integer(ciborium::value::Integer::from(v))
}

fn cbor_u32(v: u32) -> Value {
    Value::Integer(ciborium::value::Integer::from(v))
}

fn cbor_u64(v: u64) -> Value {
    Value::Integer(ciborium::value::Integer::from(v))
}

const fn cbor_bool(v: bool) -> Value {
    Value::Bool(v)
}

fn cbor_tstr(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn cbor_id(id: EntityId) -> Value {
    let n: u128 = id.inner().into();
    cbor_bytes(&n.to_be_bytes())
}

fn cbor_encode(value: &Value) -> Result<Vec<u8>, ConsentCodecError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)
        .map_err(|_| ConsentCodecError::CborError)
        .map(|()| buf)
}

fn decode_array(bytes: &[u8], expected_len: usize) -> Result<Vec<Value>, ConsentCodecError> {
    let mut cursor = Cursor::new(bytes);
    ciborium::from_reader(&mut cursor)
        .map_err(|_| ConsentCodecError::CborError)
        .and_then(|value| {
            if cursor.position() != bytes.len() as u64 {
                return Err(ConsentCodecError::TrailingBytes);
            }
            cbor_encode(&value).and_then(|canonical| {
                if canonical != bytes {
                    return Err(ConsentCodecError::NonCanonicalEncoding);
                }
                match value {
                    Value::Array(items) if items.len() == expected_len => Ok(items),
                    Value::Array(_) => Err(ConsentCodecError::WrongArrayLength),
                    _ => Err(ConsentCodecError::CborError),
                }
            })
        })
}

fn decode_magic(val: &Value, expected: [u8; 4]) -> Result<(), ConsentCodecError> {
    match val {
        Value::Bytes(b) if b.as_slice() == expected => Ok(()),
        _ => Err(ConsentCodecError::WrongMagic),
    }
}

fn decode_version(val: &Value) -> Result<(), ConsentCodecError> {
    match val {
        Value::Integer(n) if u8::try_from(*n).ok() == Some(VERSION_V1) => Ok(()),
        _ => Err(ConsentCodecError::WrongVersion),
    }
}

fn decode_u8(val: &Value) -> Result<u8, ConsentCodecError> {
    match val {
        Value::Integer(n) => u8::try_from(*n).map_err(|_| ConsentCodecError::WrongFieldType),
        _ => Err(ConsentCodecError::WrongFieldType),
    }
}

fn decode_u16(val: &Value) -> Result<u16, ConsentCodecError> {
    match val {
        Value::Integer(n) => u16::try_from(*n).map_err(|_| ConsentCodecError::WrongFieldType),
        _ => Err(ConsentCodecError::WrongFieldType),
    }
}

fn decode_u32(val: &Value) -> Result<u32, ConsentCodecError> {
    match val {
        Value::Integer(n) => u32::try_from(*n).map_err(|_| ConsentCodecError::WrongFieldType),
        _ => Err(ConsentCodecError::WrongFieldType),
    }
}

fn decode_u64(val: &Value) -> Result<u64, ConsentCodecError> {
    match val {
        Value::Integer(n) => u64::try_from(*n).map_err(|_| ConsentCodecError::WrongFieldType),
        _ => Err(ConsentCodecError::WrongFieldType),
    }
}

const fn decode_bool(val: &Value) -> Result<bool, ConsentCodecError> {
    match val {
        Value::Bool(b) => Ok(*b),
        _ => Err(ConsentCodecError::WrongFieldType),
    }
}

fn decode_id(val: &Value) -> Result<EntityId, ConsentCodecError> {
    match val {
        Value::Bytes(b) if b.len() == 16 => {
            let mut arr = [0_u8; 16];
            arr.copy_from_slice(b);
            let n = u128::from_be_bytes(arr);
            Ok(EntityId::from_ulid(ulid::Ulid::from(n)))
        }
        _ => Err(ConsentCodecError::WrongFieldType),
    }
}

fn decode_tstr_max(val: &Value, max: usize) -> Result<String, ConsentCodecError> {
    match val {
        Value::Text(s) => {
            if s.len() > max {
                Err(ConsentCodecError::PurposeTooLong { size: s.len() })
            } else {
                Ok(s.clone())
            }
        }
        _ => Err(ConsentCodecError::WrongFieldType),
    }
}

/// A `consent.granted.v1` event.
///
/// Array (12 elements):
/// `[magic_bstr4="CGV1", version_u8=1, subject_id_bstr16, grantee_id_bstr16,
///   purpose_tstr, modalities_u8, min_geo_resolution_u8,
///   fork_permitted_bool, export_permitted_bool,
///   retention_days_u16, expiry_secs_u32, grant_seq_u64]`
///
/// `expiry_secs`: 0 = no expiry. `retention_days`: 0 = session-only.
/// `grant_seq`: Timeline.seq at the time this event was appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentGrantedV1 {
    pub subject_id: EntityId,
    pub grantee_id: EntityId,
    /// UTF-8 string, max 128 bytes.
    pub purpose: String,
    /// Bitmask of the documented modality constants.
    pub modalities: u8,
    /// 0 = no floor, 1 = 0.1-degree.
    pub min_geo_resolution: u8,
    pub fork_permitted: bool,
    pub export_permitted: bool,
    /// 0 = session-only.
    pub retention_days: u16,
    /// 0 = no expiry.
    pub expiry_secs: u32,
    /// Timeline.seq at grant time.
    pub grant_seq: u64,
}

impl ConsentGrantedV1 {
    /// Validate every value-level constraint of the V1 grant contract.
    ///
    /// This single validation boundary is used both before encoding and after
    /// decoding so the encoder cannot emit a grant its decoder rejects.
    ///
    /// # Errors
    /// Returns a closed codec error when a field is outside the V1 contract.
    pub const fn validate(&self) -> Result<(), ConsentCodecError> {
        if self.purpose.len() > MAX_PURPOSE_BYTES {
            return Err(ConsentCodecError::PurposeTooLong {
                size: self.purpose.len(),
            });
        }
        if self.modalities & !0x0F != 0 || self.min_geo_resolution > 1 {
            return Err(ConsentCodecError::FieldOutOfBounds);
        }
        Ok(())
    }

    /// Encode to canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns [`ConsentCodecError::PurposeTooLong`] if `purpose` exceeds 128 bytes.
    pub fn encode(&self) -> Result<CanonicalBytes, ConsentCodecError> {
        self.validate().and_then(|()| {
            let arr = Value::Array(vec![
                cbor_bytes(&MAGIC_CGV1),
                cbor_u8(VERSION_V1),
                cbor_id(self.subject_id),
                cbor_id(self.grantee_id),
                cbor_tstr(&self.purpose),
                cbor_u8(self.modalities),
                cbor_u8(self.min_geo_resolution),
                cbor_bool(self.fork_permitted),
                cbor_bool(self.export_permitted),
                cbor_u16(self.retention_days),
                cbor_u32(self.expiry_secs),
                cbor_u64(self.grant_seq),
            ]);
            cbor_encode(&arr).map(CanonicalBytes::from_vec)
        })
    }

    /// Decode from canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns a [`ConsentCodecError`] on any malformed input.
    pub fn decode(bytes: &CanonicalBytes) -> Result<Self, ConsentCodecError> {
        decode_array(bytes.as_slice(), 12).and_then(|items| {
            decode_magic(&items[0], MAGIC_CGV1)
                .and_then(|()| decode_version(&items[1]))
                .and_then(|()| decode_grant_parties(&items))
                .and_then(|(subject_id, grantee_id, purpose)| {
                    decode_grant_permissions(&items).and_then(|permissions| {
                        decode_grant_retention(&items).map(|retention| Self {
                            subject_id,
                            grantee_id,
                            purpose,
                            modalities: permissions.modalities,
                            min_geo_resolution: permissions.min_geo_resolution,
                            fork_permitted: permissions.fork_permitted,
                            export_permitted: permissions.export_permitted,
                            retention_days: retention.retention_days,
                            expiry_secs: retention.expiry_secs,
                            grant_seq: retention.grant_seq,
                        })
                    })
                })
                .and_then(|grant| grant.validate().map(|()| grant))
        })
    }
}

// Grant fields decode in three groups, in array order.
fn decode_grant_parties(
    items: &[Value],
) -> Result<(EntityId, EntityId, String), ConsentCodecError> {
    decode_id(&items[2]).and_then(|subject_id| {
        decode_id(&items[3]).and_then(|grantee_id| {
            decode_tstr_max(&items[4], MAX_PURPOSE_BYTES)
                .map(|purpose| (subject_id, grantee_id, purpose))
        })
    })
}

struct GrantPermissions {
    modalities: u8,
    min_geo_resolution: u8,
    fork_permitted: bool,
    export_permitted: bool,
}

fn decode_grant_permissions(items: &[Value]) -> Result<GrantPermissions, ConsentCodecError> {
    decode_u8(&items[5]).and_then(|modalities| {
        decode_u8(&items[6]).and_then(|min_geo_resolution| {
            decode_bool(&items[7]).and_then(|fork_permitted| {
                decode_bool(&items[8]).map(|export_permitted| GrantPermissions {
                    modalities,
                    min_geo_resolution,
                    fork_permitted,
                    export_permitted,
                })
            })
        })
    })
}

struct GrantRetention {
    retention_days: u16,
    expiry_secs: u32,
    grant_seq: u64,
}

fn decode_grant_retention(items: &[Value]) -> Result<GrantRetention, ConsentCodecError> {
    decode_u16(&items[9]).and_then(|retention_days| {
        decode_u32(&items[10]).and_then(|expiry_secs| {
            decode_u64(&items[11]).map(|grant_seq| GrantRetention {
                retention_days,
                expiry_secs,
                grant_seq,
            })
        })
    })
}

/// A `consent.revoked.v1` event.
///
/// Array (6 elements):
/// `[magic_bstr4="CRV1", version_u8=1, subject_id_bstr16, grantee_id_bstr16,
///   grant_seq_u64, fence_seq_u64]`
///
/// `fence_seq`: Timeline.seq at revocation. Sessions with
/// `logical_head >= fence_seq` must terminate immediately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRevokedV1 {
    pub subject_id: EntityId,
    pub grantee_id: EntityId,
    /// Timeline.seq of the `consent.granted.v1` being revoked.
    pub grant_seq: u64,
    /// Timeline.seq at revocation. Sessions past this seq must close.
    pub fence_seq: u64,
}

impl ConsentRevokedV1 {
    /// Validate the Timeline coordinates carried by this V1 revocation.
    ///
    /// A revocation is a durable Timeline event, so neither its grant nor its
    /// fence coordinate may use the zero sentinel. The host's append fence
    /// separately verifies that the fence is the next committed sequence.
    ///
    /// # Errors
    ///
    /// Returns [`ConsentCodecError::FieldOutOfBounds`] when either coordinate is zero.
    pub const fn validate(&self) -> Result<(), ConsentCodecError> {
        if self.grant_seq == 0 || self.fence_seq == 0 {
            Err(ConsentCodecError::FieldOutOfBounds)
        } else {
            Ok(())
        }
    }

    /// Encode to canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns a closed codec error when the Timeline coordinates are invalid.
    pub fn encode(&self) -> Result<CanonicalBytes, ConsentCodecError> {
        self.validate().and_then(|()| {
            let arr = Value::Array(vec![
                cbor_bytes(&MAGIC_CRV1),
                cbor_u8(VERSION_V1),
                cbor_id(self.subject_id),
                cbor_id(self.grantee_id),
                cbor_u64(self.grant_seq),
                cbor_u64(self.fence_seq),
            ]);
            cbor_encode(&arr).map(CanonicalBytes::from_vec)
        })
    }

    /// Decode from canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns a [`ConsentCodecError`] on any malformed input.
    pub fn decode(bytes: &CanonicalBytes) -> Result<Self, ConsentCodecError> {
        decode_array(bytes.as_slice(), 6).and_then(|items| {
            decode_magic(&items[0], MAGIC_CRV1)
                .and_then(|()| decode_version(&items[1]))
                .and_then(|()| decode_id(&items[2]))
                .and_then(|subject_id| {
                    decode_id(&items[3]).and_then(|grantee_id| {
                        decode_u64(&items[4]).and_then(|grant_seq| {
                            decode_u64(&items[5]).and_then(|fence_seq| {
                                let revocation = Self {
                                    subject_id,
                                    grantee_id,
                                    grant_seq,
                                    fence_seq,
                                };
                                revocation.validate().map(|()| revocation)
                            })
                        })
                    })
                })
        })
    }
}

/// Capability token issued by the Gateway on a valid `consent.granted.v1`.
///
/// Callers must present this token before emitting event drafts or reading
/// sensitive Projection fields for a human-subject entity. Per-step check:
/// `token.fence_seq > current_timeline_head` and the durable grant policy is
/// rechecked at the operation's current time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentCapabilityToken {
    authority_id: u64,
    timeline_id: TimelineId,
    subject_id: EntityId,
    grantee_id: EntityId,
    modalities: u8,
    min_geo_resolution: u8,
    fork_permitted: bool,
    export_permitted: bool,
    retention_days: u16,
    grant_seq: u64,
    /// `u64::MAX` until revocation; set to `consent.revoked.v1.fence_seq` on revocation.
    fence_seq: u64,
}

impl ConsentCapabilityToken {
    /// Return `true` if this token is still valid at `timeline_head`.
    ///
    /// Valid when `fence_seq > timeline_head`.
    #[must_use]
    pub const fn is_valid_at(&self, timeline_head: u64) -> bool {
        self.fence_seq > timeline_head
    }

    /// Return the subject bound to this host-issued capability.
    #[must_use]
    pub const fn subject_id(&self) -> EntityId {
        self.subject_id
    }

    /// Return the grantee bound to this host-issued capability.
    #[must_use]
    pub const fn grantee_id(&self) -> EntityId {
        self.grantee_id
    }

    /// Return the durable sequence of the bound grant.
    #[must_use]
    pub const fn grant_seq(&self) -> u64 {
        self.grant_seq
    }

    /// Return the Timeline bound to this host-issued capability.
    #[must_use]
    pub const fn timeline_id(&self) -> TimelineId {
        self.timeline_id
    }

    /// Return the minimum geographic resolution permitted by the grant.
    #[must_use]
    pub const fn min_geo_resolution(&self) -> u8 {
        self.min_geo_resolution
    }

    /// Return whether the grant permits Timeline forks.
    #[must_use]
    pub const fn fork_permitted(&self) -> bool {
        self.fork_permitted
    }

    /// Return whether the grant permits export operations.
    #[must_use]
    pub const fn export_permitted(&self) -> bool {
        self.export_permitted
    }

    /// Return the durable retention period in days.
    #[must_use]
    pub const fn retention_days(&self) -> u16 {
        self.retention_days
    }

    /// Enforce the durable policy attached to one event family.
    ///
    /// Unknown event families are public by default; sensitive families must
    /// match both the modality bit and any policy flag they imply.
    ///
    /// # Errors
    /// Returns the specific policy error when this token cannot authorize the
    /// requested event family.
    pub fn authorize_event_type(&self, event_type: &Kind) -> Result<(), ConsentError> {
        let required_modality = required_modality_for_event(event_type);
        if required_modality != 0 && self.modalities & required_modality != required_modality {
            return Err(ConsentError::ModalityNotGranted);
        }
        if required_modality == MODALITY_EXPORT && !self.export_permitted {
            return Err(ConsentError::ExportNotPermitted);
        }
        if event_type.as_str().starts_with("timeline.fork.") && !self.fork_permitted {
            return Err(ConsentError::ForkNotPermitted);
        }
        if event_type.as_str().starts_with("retention.") && self.retention_days == 0 {
            return Err(ConsentError::RetentionNotPermitted);
        }
        Ok(())
    }

    /// Enforce the grant's geographic-resolution floor.
    ///
    /// # Errors
    /// Returns [`ConsentError::GeoResolutionNotPermitted`] when the requested
    /// resolution is finer than the durable grant permits.
    pub const fn authorize_geo_resolution(&self, resolution: u8) -> Result<(), ConsentError> {
        if resolution < self.min_geo_resolution {
            Err(ConsentError::GeoResolutionNotPermitted)
        } else {
            Ok(())
        }
    }

    /// Enforce the grant's retention duration.
    ///
    /// # Errors
    /// Returns [`ConsentError::RetentionNotPermitted`] when the requested
    /// duration exceeds the durable grant.
    pub const fn authorize_retention(&self, days: u16) -> Result<(), ConsentError> {
        if self.retention_days == 0 || days > self.retention_days {
            Err(ConsentError::RetentionNotPermitted)
        } else {
            Ok(())
        }
    }

    /// Apply the matching durable revocation without mutating Timeline history.
    ///
    /// A repeated or earlier fence can only preserve or further restrict access.
    ///
    /// # Errors
    /// Returns the closed no-consent error when the revocation names another grant.
    pub fn invalidate_with(&mut self, revocation: &ConsentRevokedV1) -> Result<(), ConsentError> {
        if self.subject_id != revocation.subject_id
            || self.grantee_id != revocation.grantee_id
            || self.grant_seq != revocation.grant_seq
        {
            return Err(ConsentError::NoConsent);
        }
        self.fence_seq = self.fence_seq.min(revocation.fence_seq);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct ActiveConsent {
    token: ConsentCapabilityToken,
    expiry_secs: u32,
}

type SessionKey = (TimelineId, EntityId, EntityId, u64);
type ActiveConsentSessions = HashMap<SessionKey, ActiveConsent>;

enum RestoredConsentEvent {
    Granted(GrantFacts),
    Revoked(ConsentRevokedV1),
}

/// The clear fields that decide a consent session, whichever grant carried them.
#[derive(Clone, Copy)]
struct GrantFacts {
    subject_id: EntityId,
    grantee_id: EntityId,
    modalities: u8,
    min_geo_resolution: u8,
    fork_permitted: bool,
    export_permitted: bool,
    retention_days: u16,
    expiry_secs: u32,
    grant_seq: u64,
}

impl From<&ConsentGrantedV1> for GrantFacts {
    fn from(grant: &ConsentGrantedV1) -> Self {
        Self {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            modalities: grant.modalities,
            min_geo_resolution: grant.min_geo_resolution,
            fork_permitted: grant.fork_permitted,
            export_permitted: grant.export_permitted,
            retention_days: grant.retention_days,
            expiry_secs: grant.expiry_secs,
            grant_seq: grant.grant_seq,
        }
    }
}

impl From<&ConsentGrantPolicyV1> for GrantFacts {
    fn from(policy: &ConsentGrantPolicyV1) -> Self {
        Self {
            subject_id: policy.subject_id,
            grantee_id: policy.grantee_id,
            modalities: policy.modalities,
            min_geo_resolution: policy.min_geo_resolution,
            fork_permitted: policy.fork_permitted,
            export_permitted: policy.export_permitted,
            retention_days: policy.retention_days,
            expiry_secs: policy.expiry_secs,
            grant_seq: policy.grant_seq,
        }
    }
}

/// One entry of a consent history handed to the authority in Timeline Order.
#[derive(Clone, Copy, Debug)]
pub enum ConsentHistoryEntry<'event> {
    /// A grant the host has already authenticated and structurally decoded;
    /// the authority still checks its bounds.
    Grant(ConsentGrantPolicyV1),
    /// Any other committed Event of the Timeline, decoded by the authority.
    Event(&'event crate::event::Event),
}

impl GrantFacts {
    const fn session(
        self,
        authority_id: u64,
        timeline_id: TimelineId,
    ) -> (SessionKey, ActiveConsent) {
        let token = ConsentCapabilityToken {
            authority_id,
            timeline_id,
            subject_id: self.subject_id,
            grantee_id: self.grantee_id,
            modalities: self.modalities,
            min_geo_resolution: self.min_geo_resolution,
            fork_permitted: self.fork_permitted,
            export_permitted: self.export_permitted,
            retention_days: self.retention_days,
            grant_seq: self.grant_seq,
            fence_seq: u64::MAX,
        };
        let key = (
            timeline_id,
            self.subject_id,
            self.grantee_id,
            self.grant_seq,
        );
        (
            key,
            ActiveConsent {
                token,
                expiry_secs: self.expiry_secs,
            },
        )
    }
}

/// Host-owned reservation that serializes a durable revocation with protected
/// appends using the same [`ConsentAuthority`] state.
///
/// A reservation temporarily fences its session before the host begins the
/// durable append. The host must commit it after that append succeeds or
/// abort it when the append fails.
#[derive(Debug)]
pub struct ConsentRevocationReservation {
    active: Arc<Mutex<ActiveConsentSessions>>,
    authority_id: u64,
    timeline_id: TimelineId,
    subject_id: EntityId,
    grantee_id: EntityId,
    grant_seq: u64,
    previous_fence_seq: u64,
    pending_fence_seq: u64,
    fence_seq: u64,
    completed: bool,
}

/// Opaque capability of the owner process to append `consent.granted.v1`.
///
/// It is minted once at the owner composition root from fresh randomness and
/// is not derived from a [`ConsentAuthority`] or the Gateway consent lease.
/// The root binds it with
/// [`EventStore::bind_owner_consent_permit`](crate::EventStore::bind_owner_consent_permit)
/// before any consumer gets a handle. Until activation, only the test-support
/// `mint_owner_consent_permit` can mint it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OwnerConsentPermitV1 {
    nonce: [u8; 32],
}

impl OwnerConsentPermitV1 {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) const fn from_nonce(nonce: [u8; 32]) -> Self {
        Self { nonce }
    }
}

impl std::fmt::Debug for OwnerConsentPermitV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OwnerConsentPermitV1(..)")
    }
}

/// Opaque host capability required to append Gateway-owned consent Events.
///
/// The capability is issued only by a [`ConsentAuthority`]. Requiring it at
/// the [`EventStore`](crate::EventStore) boundary prevents a capability-free
/// adapter caller from bypassing the Gateway consent host seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsentAppendPermit {
    authority_id: u64,
    pub(crate) origin: ConsentAuthorityOriginV1,
}

impl ConsentRevocationReservation {
    fn rollback(&mut self) {
        if self.completed {
            return;
        }
        let key = (
            self.timeline_id,
            self.subject_id,
            self.grantee_id,
            self.grant_seq,
        );
        let mut sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = sessions.get_mut(&key) {
            if active.token.fence_seq == self.pending_fence_seq {
                active.token.fence_seq = self.previous_fence_seq;
            }
        }
        drop(sessions);
        self.completed = true;
    }

    /// Publish the durable revocation fence after its Event append succeeds.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] when the reserved session has already
    /// changed or disappeared. The reservation then rolls back on drop unless
    /// the fence was published successfully.
    pub fn commit_durable(mut self) -> Result<(), ConsentError> {
        let key = (
            self.timeline_id,
            self.subject_id,
            self.grantee_id,
            self.grant_seq,
        );
        let mut sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(active) = sessions.get_mut(&key) else {
            return Err(ConsentError::NoConsent);
        };
        if active.token.fence_seq != self.pending_fence_seq {
            return Err(ConsentError::NoConsent);
        }
        active.token.fence_seq = self.fence_seq;
        drop(sessions);
        self.completed = true;
        Ok(())
    }

    /// Abort a durable revocation that was not appended.
    #[must_use]
    pub fn abort_durable(mut self) -> bool {
        let was_pending = !self.completed;
        self.rollback();
        was_pending
    }
}

impl Drop for ConsentRevocationReservation {
    fn drop(&mut self) {
        self.rollback();
    }
}

/// Host-owned authority that issues and invalidates consent capabilities.
///
/// Its identity and active sessions are private. A capability minted by a
/// different authority therefore fails validation against this authority.
#[derive(Clone)]
pub struct ConsentAuthority {
    authority_id: u64,
    active: Arc<Mutex<ActiveConsentSessions>>,
    pub(crate) origin: ConsentAuthorityOriginV1,
    pub(crate) quarantine: QuarantineLatch,
}

static NEXT_CONSENT_AUTHORITY_ID: AtomicU64 = AtomicU64::new(1);

impl ConsentAuthority {
    /// Create a host-owned authority with an explicit origin.
    ///
    /// A `Leased` origin needs a lease generation, which only test-support
    /// builds can construct.
    #[must_use]
    pub fn new(origin: ConsentAuthorityOriginV1) -> Self {
        Self {
            authority_id: NEXT_CONSENT_AUTHORITY_ID.fetch_add(1, Ordering::Relaxed),
            active: Arc::new(Mutex::new(HashMap::new())),
            origin,
            quarantine: QuarantineLatch::default(),
        }
    }

    /// Create a host-owned authority together with its append permit.
    #[must_use]
    pub fn new_with_permit() -> (Self, ConsentAppendPermit) {
        let authority = Self::new(ConsentAuthorityOriginV1::Unshared);
        let permit = authority.mint_append_permit();
        (authority, permit)
    }

    fn admit_restore(&self, count: usize) -> Result<(), ConsentCodecError> {
        if self.state() == ConsentAuthorityStateV1::Quarantined {
            return Err(ConsentCodecError::Quarantined);
        }
        if count > MAX_CONSENT_HISTORY_EVENTS {
            return Err(ConsentCodecError::HistoryTooLong { count });
        }
        Ok(())
    }

    fn serving<T>(&self, outcome: Result<T, ConsentError>) -> Result<T, ConsentError> {
        match self.state() {
            ConsentAuthorityStateV1::Serving => outcome,
            ConsentAuthorityStateV1::Quarantined => Err(ConsentError::Quarantined),
        }
    }

    fn refuse_if_quarantined(&self) -> Result<(), ConsentError> {
        self.serving(Ok(()))
    }

    /// Mint the opaque permit required by the dedicated consent append port.
    ///
    /// Only [`Self::serving_append_permit`] and [`Self::new_with_permit`] call
    /// this; the first refuses a quarantined authority and the second mints from
    /// a fresh serving one, so a quarantined authority never mints one.
    pub(crate) const fn mint_append_permit(&self) -> ConsentAppendPermit {
        ConsentAppendPermit {
            authority_id: self.authority_id,
            origin: self.origin,
        }
    }

    /// Record a durably committed grant bound to one Timeline.
    #[must_use]
    pub fn record_grant_on_timeline(
        &self,
        timeline_id: TimelineId,
        grant: &ConsentGrantedV1,
    ) -> ConsentCapabilityToken {
        self.record_facts(timeline_id, GrantFacts::from(grant))
    }

    fn record_facts(&self, timeline_id: TimelineId, facts: GrantFacts) -> ConsentCapabilityToken {
        let (key, active) = facts.session(self.authority_id, timeline_id);
        let token = active.token.clone();
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, active);
        token
    }

    /// Confirm that a durable revocation names an active session on a Timeline.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] when no active session matches.
    pub fn validate_revocation_on_timeline(
        &self,
        timeline_id: TimelineId,
        revocation: &ConsentRevokedV1,
    ) -> Result<(), ConsentError> {
        self.serving(self.validate_revocation_with_timeline(timeline_id, revocation))
    }

    /// Reserve a durable revocation and fence protected appends immediately.
    ///
    /// The returned reservation must be passed to
    /// [`Self::commit_revocation`] after the Gateway has durably appended the
    /// revocation, or to [`Self::abort_revocation`] when that append fails.
    /// While the reservation is active, protected appends for this exact
    /// session fail closed even though the durable Event is not yet present.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] when the session is absent and
    /// [`ConsentError::Revoked`] when another revocation already fenced it.
    pub fn begin_revocation_on_timeline(
        &self,
        timeline_id: TimelineId,
        revocation: &ConsentRevokedV1,
    ) -> Result<ConsentRevocationReservation, ConsentError> {
        self.refuse_if_quarantined()?;
        self.reserve_revocation(timeline_id, revocation)
    }

    fn reserve_revocation(
        &self,
        timeline_id: TimelineId,
        revocation: &ConsentRevokedV1,
    ) -> Result<ConsentRevocationReservation, ConsentError> {
        let pending_fence_seq = revocation.fence_seq.saturating_sub(1);
        let key = (
            timeline_id,
            revocation.subject_id,
            revocation.grantee_id,
            revocation.grant_seq,
        );
        let mut sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(active) = sessions.get_mut(&key) else {
            return Err(ConsentError::NoConsent);
        };
        let already_fenced = match active.token.fence_seq.cmp(&revocation.fence_seq) {
            std::cmp::Ordering::Less | std::cmp::Ordering::Equal => true,
            std::cmp::Ordering::Greater => false,
        };
        if already_fenced {
            return Err(ConsentError::Revoked);
        }
        let previous_fence_seq = active.token.fence_seq;
        active.token.fence_seq = pending_fence_seq;
        let reservation = ConsentRevocationReservation {
            active: Arc::clone(&self.active),
            authority_id: self.authority_id,
            timeline_id,
            subject_id: revocation.subject_id,
            grantee_id: revocation.grantee_id,
            grant_seq: revocation.grant_seq,
            previous_fence_seq,
            pending_fence_seq,
            fence_seq: revocation.fence_seq,
            completed: false,
        };
        drop(sessions);
        Ok(reservation)
    }

    /// Publish a successfully appended revocation's durable fence.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] when the reservation belongs to a
    /// different authority or the reserved session no longer exists.
    pub fn commit_revocation(
        &self,
        reservation: ConsentRevocationReservation,
    ) -> Result<(), ConsentError> {
        if reservation.authority_id != self.authority_id {
            return Err(ConsentError::NoConsent);
        }
        reservation.commit_durable()
    }

    /// Abort a failed durable revocation append and restore its prior fence.
    ///
    /// A later direct revocation or grant publication is preserved if it has
    /// already changed the session while the reservation was being resolved.
    #[must_use]
    pub fn abort_revocation(&self, reservation: ConsentRevocationReservation) -> bool {
        if reservation.authority_id != self.authority_id {
            drop(reservation);
            return false;
        }
        reservation.abort_durable()
    }

    fn validate_revocation_with_timeline(
        &self,
        timeline_id: TimelineId,
        revocation: &ConsentRevokedV1,
    ) -> Result<(), ConsentError> {
        let key = (
            timeline_id,
            revocation.subject_id,
            revocation.grantee_id,
            revocation.grant_seq,
        );
        let active = {
            let sessions = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions.contains_key(&key)
        };
        if !active {
            return Err(ConsentError::NoConsent);
        }
        Ok(())
    }

    /// Apply a durable revocation to its matching Timeline-bound session.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] when no active session matches.
    pub fn record_revocation_on_timeline(
        &self,
        timeline_id: TimelineId,
        revocation: &ConsentRevokedV1,
    ) -> Result<(), ConsentError> {
        self.record_revocation_with_timeline(timeline_id, revocation)
    }

    fn record_revocation_with_timeline(
        &self,
        timeline_id: TimelineId,
        revocation: &ConsentRevokedV1,
    ) -> Result<(), ConsentError> {
        let key = (
            timeline_id,
            revocation.subject_id,
            revocation.grantee_id,
            revocation.grant_seq,
        );
        match self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&key)
        {
            Some(active) => {
                active.token.fence_seq = active.token.fence_seq.min(revocation.fence_seq);
            }
            None => {
                return Err(ConsentError::NoConsent);
            }
        }
        Ok(())
    }

    /// Revalidate an exact host session against its bound Timeline.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] for a mismatched authority, token,
    /// or Timeline; otherwise returns revocation or expiry errors.
    pub fn validate_on_timeline(
        &self,
        timeline_id: TimelineId,
        token: &ConsentCapabilityToken,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        self.serving(self.validate_with_timeline(timeline_id, token, timeline_head, now_secs))
    }

    /// Validate the active location authority for a subject when an ingress
    /// adapter cannot carry a caller-issued capability token.
    ///
    /// The host still binds the operation to the authoritative Timeline head;
    /// this seam is used only after the private adapter has authenticated the
    /// subject and before it is allowed to admit geographic evidence.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`], [`ConsentError::Revoked`],
    /// [`ConsentError::Expired`], or [`ConsentError::ModalityNotGranted`]
    /// when no current location authority covers the subject.
    pub fn validate_location_subject_on_timeline(
        &self,
        timeline_id: TimelineId,
        subject_id: EntityId,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        self.serving(Self::validate_location_subject_in_sessions(
            &self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            timeline_id,
            subject_id,
            timeline_head,
            now_secs,
        ))
    }

    fn validate_location_subject_in_sessions(
        sessions: &ActiveConsentSessions,
        timeline_id: TimelineId,
        subject_id: EntityId,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        let Some((key, active)) = sessions.iter().find(|((timeline, subject, _, _), _)| {
            *timeline == timeline_id && *subject == subject_id
        }) else {
            return Err(ConsentError::NoConsent);
        };
        Self::validate_from_sessions(sessions, key, &active.token, timeline_head, now_secs)?;
        active
            .token
            .authorize_event_type(&Kind::new("geo.location"))?;
        active
            .token
            .authorize_geo_resolution(crate::GEO_LOCATION_V1_RESOLUTION)
    }

    fn validate_with_timeline(
        &self,
        timeline_id: TimelineId,
        token: &ConsentCapabilityToken,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        if token.authority_id != self.authority_id {
            return Err(ConsentError::NoConsent);
        }
        if token.timeline_id != timeline_id {
            return Err(ConsentError::NoConsent);
        }
        let key = (
            timeline_id,
            token.subject_id,
            token.grantee_id,
            token.grant_seq,
        );
        let sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::validate_from_sessions(&sessions, &key, token, timeline_head, now_secs)
    }

    fn validate_from_sessions(
        sessions: &ActiveConsentSessions,
        key: &(TimelineId, EntityId, EntityId, u64),
        token: &ConsentCapabilityToken,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        let Some(active) = sessions.get(key) else {
            return Err(ConsentError::NoConsent);
        };
        let token_matches = active.token == *token;
        let token_is_current = active.token.is_valid_at(timeline_head);
        if !(token_matches && token_is_current) {
            return Err(ConsentError::Revoked);
        }
        if active.expiry_secs != 0 && now_secs >= u64::from(active.expiry_secs) {
            return Err(ConsentError::Expired);
        }
        Ok(())
    }

    /// Restore a complete Timeline-bound snapshot from durable consent history.
    ///
    /// Existing sessions for `timeline_id` are replaced atomically by the
    /// decoded history; sessions on other Timelines are retained. An empty
    /// history therefore clears the target Timeline. Malformed or unmatched
    /// history leaves all current sessions unchanged.
    ///
    /// # Errors
    /// Returns [`ConsentCodecError`] when a durable consent payload is invalid
    /// or a revocation has no matching grant in the same Timeline history.
    pub fn restore_from_history(
        &self,
        timeline_id: TimelineId,
        events: &[crate::event::Event],
    ) -> Result<(), ConsentCodecError> {
        let entries: Vec<_> = events.iter().map(ConsentHistoryEntry::Event).collect();
        self.restore_from_history_entries(timeline_id, &entries)
    }

    /// Restore a Timeline-bound snapshot from history in Timeline Order whose
    /// grants the host has already authenticated and decoded to clear policy.
    ///
    /// The replacement and failure behaviour is that of
    /// [`Self::restore_from_history`].
    ///
    /// # Errors
    /// Returns [`ConsentCodecError`] when a durable consent payload is invalid
    /// or a revocation has no matching grant in the same Timeline history.
    pub fn restore_from_history_entries(
        &self,
        timeline_id: TimelineId,
        entries: &[ConsentHistoryEntry<'_>],
    ) -> Result<(), ConsentCodecError> {
        self.admit_restore(entries.len())?;
        let decoded = entries
            .iter()
            .filter_map(|entry| decode_history_entry(entry).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        let mut sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut restored = sessions.clone();
        restored.retain(|(active_timeline, _, _, _), _| *active_timeline != timeline_id);
        for event in decoded {
            apply_restored(&mut restored, (self.authority_id, timeline_id), event)?;
        }
        *sessions = restored;
        drop(sessions);
        Ok(())
    }
}

fn apply_restored(
    restored: &mut ActiveConsentSessions,
    (authority_id, timeline_id): (u64, TimelineId),
    event: RestoredConsentEvent,
) -> Result<(), ConsentCodecError> {
    match event {
        RestoredConsentEvent::Granted(facts) => {
            let (key, active) = facts.session(authority_id, timeline_id);
            restored.insert(key, active);
            Ok(())
        }
        RestoredConsentEvent::Revoked(revocation) => {
            fence_session(restored, timeline_id, &revocation)
        }
    }
}

fn fence_session(
    restored: &mut ActiveConsentSessions,
    timeline_id: TimelineId,
    revocation: &ConsentRevokedV1,
) -> Result<(), ConsentCodecError> {
    let key = (
        timeline_id,
        revocation.subject_id,
        revocation.grantee_id,
        revocation.grant_seq,
    );
    let Some(active) = restored.get_mut(&key) else {
        return Err(ConsentCodecError::UnmatchedRevocation);
    };
    active.token.fence_seq = active.token.fence_seq.min(revocation.fence_seq);
    Ok(())
}

fn decode_history_entry(
    entry: &ConsentHistoryEntry<'_>,
) -> Result<Option<RestoredConsentEvent>, ConsentCodecError> {
    match entry {
        ConsentHistoryEntry::Grant(policy) => policy
            .validate()
            .map(|()| Some(RestoredConsentEvent::Granted(policy.into()))),
        ConsentHistoryEntry::Event(event) => decode_history_event(event),
    }
}

fn decode_history_event(
    event: &crate::event::Event,
) -> Result<Option<RestoredConsentEvent>, ConsentCodecError> {
    match event.event_type.as_str() {
        EVENT_TYPE_CONSENT_GRANTED_V1 => decode_history_grant(event).map(Some),
        EVENT_TYPE_CONSENT_REVOKED_V1 => decode_history_revocation(event).map(Some),
        event_type if event_type.starts_with("consent.") => Err(ConsentCodecError::WrongVersion),
        _ => Ok(None),
    }
}

fn decode_history_grant(
    event: &crate::event::Event,
) -> Result<RestoredConsentEvent, ConsentCodecError> {
    let grant = ConsentGrantedV1::decode(&event.payload)?;
    if event.entity != grant.subject_id || event.seq.as_u64() != grant.grant_seq {
        return Err(ConsentCodecError::HistoryCoordinateMismatch);
    }
    let facts = GrantFacts::from(&grant);
    Ok(RestoredConsentEvent::Granted(facts))
}

fn decode_history_revocation(
    event: &crate::event::Event,
) -> Result<RestoredConsentEvent, ConsentCodecError> {
    let revocation = ConsentRevokedV1::decode(&event.payload)?;
    if event.entity != revocation.subject_id || event.seq.as_u64() != revocation.fence_seq {
        return Err(ConsentCodecError::HistoryCoordinateMismatch);
    }
    Ok(RestoredConsentEvent::Revoked(revocation))
}

/// Plugin seam for consent enforcement.
///
/// Equivalent to `GeoLocationAdmissionStore` - prevents plugins from
/// accessing sensitive event types without a valid, non-revoked consent grant.
pub trait ConsentGate: Send + Sync {
    /// Check whether `subject` holds an active, non-revoked, non-expired consent grant
    /// that covers `event_type` at `timeline_head`. Known `geo.`/`location.`,
    /// `persona.`, `model.`, and `export.` event families also require the
    /// corresponding modality bit in the grant.
    ///
    /// Returns [`ConsentError::ConsentEventsForbidden`] for `consent.*` event
    /// types, which are Gateway-only.
    ///
    /// Returns [`ConsentError::Revoked`] if `token.fence_seq <= timeline_head`.
    /// Returns [`ConsentError::ModalityNotGranted`] when a known event family
    /// is not covered by the grant's modality bitmask.
    ///
    /// # Errors
    /// Returns a [`ConsentError`] describing why consent was not granted.
    fn check_consent(
        &self,
        timeline_id: TimelineId,
        subject: EntityId,
        event_type: &Kind,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<ConsentCapabilityToken, ConsentError>;

    /// Authorize one emitted Event at the current operation fence.
    ///
    /// Hosts call this seam for every draft, including ordinary events. A
    /// concrete authority may classify an ordinary event as public, but the
    /// classification is made by the host-owned gate rather than by the
    /// registry's operation path.
    ///
    /// # Errors
    /// Returns a [`ConsentError`] when the host policy rejects the event.
    fn authorize_event(
        &self,
        timeline_id: TimelineId,
        subject: EntityId,
        event_type: &Kind,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        self.check_consent(timeline_id, subject, event_type, timeline_head, now_secs)
            .map(|_| ())
    }

    /// Authorize a projection read for the exact subject carried by a token.
    /// Public operation contexts have no token and therefore cannot use this
    /// seam. Hosts must apply it before materializing projection state.
    ///
    /// # Errors
    /// Returns a consent-fence error when the token is not current at the read
    /// boundary.
    fn authorize_projection(
        &self,
        timeline_id: TimelineId,
        subject: EntityId,
        timeline_head: u64,
        now_secs: u64,
        token: &ConsentCapabilityToken,
    ) -> Result<(), ConsentError> {
        if token.subject_id() != subject {
            return Err(ConsentError::NoConsent);
        }
        self.validate_token(timeline_id, token, timeline_head, now_secs)
    }

    /// Fence every capability on one Timeline before a host-owned closure
    /// marker is appended.
    ///
    /// The default gate has no mutable authority state and therefore fails
    /// closed. A concrete host authority may implement this seam when a
    /// session-level consent closure must invalidate all capabilities before
    /// its durable marker becomes visible.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] when the gate cannot publish a
    /// Timeline fence.
    fn fence_timeline_at(
        &self,
        timeline_id: TimelineId,
        fence_seq: u64,
    ) -> Result<(), ConsentError> {
        let _ = (timeline_id, fence_seq);
        Err(ConsentError::NoConsent)
    }

    /// Fence one subject's capabilities before a host-owned closure marker is
    /// appended.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] when the gate cannot publish a
    /// subject fence.
    fn fence_subject_at(
        &self,
        timeline_id: TimelineId,
        subject: EntityId,
        fence_seq: u64,
    ) -> Result<(), ConsentError> {
        let _ = (timeline_id, subject, fence_seq);
        Err(ConsentError::NoConsent)
    }

    /// Fence capabilities and execute a host-owned closure while the fence is
    /// held. Concrete authorities override this to serialize the fence with
    /// the durable marker append.
    ///
    /// # Errors
    /// Returns the fence error without invoking `append` when the gate cannot
    /// publish the requested fence.
    fn with_revocation_fence(
        &self,
        timeline_id: TimelineId,
        subject: Option<EntityId>,
        fence_seq: u64,
        append: &mut dyn FnMut(),
    ) -> Result<(), ConsentError> {
        match subject {
            Some(subject) => self.fence_subject_at(timeline_id, subject, fence_seq)?,
            None => self.fence_timeline_at(timeline_id, fence_seq)?,
        }
        append();
        Ok(())
    }

    /// Hold the host's consent fence while the caller performs its durable
    /// append. Authorities that share revocation state with this gate override
    /// this method so revocation cannot interleave between validation and the
    /// append closure.
    ///
    /// # Errors
    /// Returns the consent-fence error without invoking `append` when the
    /// capability is no longer valid.
    fn with_token_fence(
        &self,
        timeline_id: TimelineId,
        token: &ConsentCapabilityToken,
        timeline_head: u64,
        now_secs: u64,
        append: &mut dyn FnMut(),
    ) -> Result<(), ConsentError> {
        self.validate_token(timeline_id, token, timeline_head, now_secs)?;
        append();
        Ok(())
    }

    /// Revalidate a previously issued capability at an operation or commit fence.
    ///
    /// # Errors
    /// Returns [`ConsentError::NoConsent`] unless the gate implements this
    /// protected-token validation seam.
    fn validate_token(
        &self,
        timeline_id: TimelineId,
        token: &ConsentCapabilityToken,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        let _ = (timeline_id, token, timeline_head, now_secs);
        Err(ConsentError::NoConsent)
    }
}

/// Deterministic state of a protected field during replay.
///
/// Key destruction is an expected consequence of consent revocation. Replay
/// therefore returns [`FieldStateV1::RedactedDestroyed`] instead of failing or
/// manufacturing a value. The sentinel can only remove evidence, never
/// strengthen it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldStateV1 {
    /// The protected field remains available as canonical bytes.
    Present(CanonicalBytes),
    /// The field's data key was destroyed by the host's revocation lifecycle.
    RedactedDestroyed,
}

impl FieldStateV1 {
    /// Apply the replay-evidence floor implied by this field state.
    ///
    /// A destroyed field key removes the field's authoritative bytes, so an
    /// exact claim can only degrade to structural evidence. Existing weaker
    /// claims and profile incompatibility remain unchanged.
    #[must_use]
    pub const fn weaken_replay_claim(&self, current: ErasureReplayClaimV1) -> ErasureReplayClaimV1 {
        match self {
            Self::Present(_) => current,
            Self::RedactedDestroyed => match current {
                ErasureReplayClaimV1::Exact
                | ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews => {
                    ErasureReplayClaimV1::StructuralOnly
                }
                ErasureReplayClaimV1::StructuralOnly
                | ErasureReplayClaimV1::UnverifiableArtifactsMissing
                | ErasureReplayClaimV1::IncompatibleProfile => current,
            },
        }
    }
}

impl ConsentGate for ConsentAuthority {
    fn check_consent(
        &self,
        timeline_id: TimelineId,
        subject: EntityId,
        event_type: &Kind,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<ConsentCapabilityToken, ConsentError> {
        if is_consent_event_type(event_type) {
            return Err(ConsentError::ConsentEventsForbidden);
        }
        let candidate = {
            let sessions = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions
                .values()
                .find(|active| {
                    active.token.timeline_id == timeline_id
                        && active.token.subject_id == subject
                        && active.token.is_valid_at(timeline_head)
                })
                .map(|active| (active.token.clone(), active.expiry_secs))
        };
        let required_modality = required_modality_for_event(event_type);
        match candidate {
            Some((_, expiry_secs)) if expiry_secs != 0 && now_secs >= u64::from(expiry_secs) => {
                Err(ConsentError::Expired)
            }
            Some((active, _))
                if required_modality == MODALITY_EXPORT && !active.export_permitted =>
            {
                Err(ConsentError::ExportNotPermitted)
            }
            Some((active, _))
                if event_type.as_str().starts_with("timeline.fork.") && !active.fork_permitted =>
            {
                Err(ConsentError::ForkNotPermitted)
            }
            Some((active, _))
                if event_type.as_str().starts_with("retention.") && active.retention_days == 0 =>
            {
                Err(ConsentError::RetentionNotPermitted)
            }
            Some((active, _))
                if required_modality != 0
                    && active.modalities & required_modality != required_modality =>
            {
                Err(ConsentError::ModalityNotGranted)
            }
            Some((active, _)) => Ok(active),
            None => Err(ConsentError::NoConsent),
        }
    }

    fn validate_token(
        &self,
        timeline_id: TimelineId,
        token: &ConsentCapabilityToken,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        self.validate_on_timeline(timeline_id, token, timeline_head, now_secs)
    }

    fn with_token_fence(
        &self,
        timeline_id: TimelineId,
        token: &ConsentCapabilityToken,
        timeline_head: u64,
        now_secs: u64,
        append: &mut dyn FnMut(),
    ) -> Result<(), ConsentError> {
        if token.authority_id != self.authority_id || token.timeline_id != timeline_id {
            return Err(ConsentError::NoConsent);
        }
        let key = (
            timeline_id,
            token.subject_id,
            token.grantee_id,
            token.grant_seq,
        );
        let sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::validate_from_sessions(&sessions, &key, token, timeline_head, now_secs)?;
        append();
        Ok(())
    }

    fn authorize_event(
        &self,
        timeline_id: TimelineId,
        subject: EntityId,
        event_type: &Kind,
        timeline_head: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        if is_consent_event_type(event_type) {
            return Err(ConsentError::ConsentEventsForbidden);
        }
        if is_consent_sensitive_event_type(event_type) {
            // Public operation contexts do not carry a caller capability. A
            // sensitive event therefore cannot borrow whichever active grant
            // happens to match its entity; callers must use a protected API
            // with the exact host-issued token.
            return Err(ConsentError::NoConsent);
        }
        let _ = (timeline_id, subject, timeline_head, now_secs);
        Ok(())
    }

    fn fence_timeline_at(
        &self,
        timeline_id: TimelineId,
        fence_seq: u64,
    ) -> Result<(), ConsentError> {
        let pending_fence_seq = fence_seq.saturating_sub(1);
        let mut sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ((active_timeline, _, _, _), active) in &mut *sessions {
            if *active_timeline == timeline_id {
                active.token.fence_seq = active.token.fence_seq.min(pending_fence_seq);
            }
        }
        drop(sessions);
        Ok(())
    }

    fn fence_subject_at(
        &self,
        timeline_id: TimelineId,
        subject: EntityId,
        fence_seq: u64,
    ) -> Result<(), ConsentError> {
        let pending_fence_seq = fence_seq.saturating_sub(1);
        let mut sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ((active_timeline, active_subject, _, _), active) in &mut *sessions {
            if *active_timeline == timeline_id && *active_subject == subject {
                active.token.fence_seq = active.token.fence_seq.min(pending_fence_seq);
            }
        }
        drop(sessions);
        Ok(())
    }

    fn with_revocation_fence(
        &self,
        timeline_id: TimelineId,
        subject: Option<EntityId>,
        fence_seq: u64,
        append: &mut dyn FnMut(),
    ) -> Result<(), ConsentError> {
        let pending_fence_seq = fence_seq.saturating_sub(1);
        let mut sessions = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ((active_timeline, active_subject, _, _), active) in &mut *sessions {
            let subject_matches = subject.is_none_or(|subject| *active_subject == subject);
            if *active_timeline == timeline_id && subject_matches {
                active.token.fence_seq = active.token.fence_seq.min(pending_fence_seq);
            }
        }
        append();
        drop(sessions);
        Ok(())
    }
}

/// Listener implemented by `ProjectionRegistry` to invalidate caches on
/// revocation.
///
/// On folding a `consent.revoked.v1` event the registry must immediately
/// flush all projection cache entries scoped to `subject_id`.
pub trait ConsentRevocationFoldListener: Send + Sync {
    fn on_consent_revoked(&mut self, subject_id: EntityId, fence_seq: u64);
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod history_entries_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::WallTime,
        crypto::Hash,
        event::{Event, Kind, SchemaVersion},
        ids::{EntityId, EventId},
    };

    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        #[cfg_attr(coverage_nightly, coverage(off))]
        fn test_ok(self) -> T {
            self.unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!(
                    "unexpected consent fixture error: {error:?}"
                )))
            })
        }
    }

    trait TestErrorExt<E> {
        fn test_err(self) -> E;
    }

    impl<T, E: std::fmt::Debug> TestErrorExt<E> for Result<T, E> {
        #[cfg_attr(coverage_nightly, coverage(off))]
        fn test_err(self) -> E {
            match self {
                Ok(_) => std::panic::resume_unwind(Box::new("expected consent fixture error")),
                Err(error) => error,
            }
        }
    }

    fn sample_granted() -> ConsentGrantedV1 {
        ConsentGrantedV1 {
            subject_id: EntityId::new(),
            grantee_id: EntityId::new(),
            purpose: "decision-preview".to_owned(),
            modalities: MODALITY_LOCATION | MODALITY_PERSONA,
            min_geo_resolution: 1,
            fork_permitted: true,
            export_permitted: false,
            retention_days: 30,
            expiry_secs: 0,
            grant_seq: 42,
        }
    }

    fn sample_revoked(grant: &ConsentGrantedV1) -> ConsentRevokedV1 {
        ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 100,
        }
    }

    fn record_test_grant(
        authority: &ConsentAuthority,
        grant: &ConsentGrantedV1,
    ) -> (TimelineId, ConsentCapabilityToken) {
        let timeline = TimelineId::new();
        let token = authority.record_grant_on_timeline(timeline, grant);
        (timeline, token)
    }

    #[test]
    fn location_validation_requires_a_subject_session() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        assert_eq!(
            authority.validate_location_subject_on_timeline(
                TimelineId::new(),
                EntityId::new(),
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );
    }

    #[test]
    fn location_validation_matches_timeline_and_subject() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = sample_granted();
        let timeline = TimelineId::new();
        let _token = authority.record_grant_on_timeline(timeline, &grant);

        assert_eq!(
            authority.validate_location_subject_on_timeline(timeline, grant.subject_id, 0, 0,),
            Ok(())
        );
        assert_eq!(
            authority.validate_location_subject_on_timeline(
                TimelineId::new(),
                grant.subject_id,
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );
        assert_eq!(
            authority.validate_location_subject_on_timeline(timeline, EntityId::new(), 0, 0,),
            Err(ConsentError::NoConsent)
        );
    }

    fn quarantine_fixture() -> (
        ConsentAuthority,
        ConsentGrantedV1,
        TimelineId,
        ConsentCapabilityToken,
    ) {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = sample_granted();
        let (timeline, token) = record_test_grant(&authority, &grant);
        (authority, grant, timeline, token)
    }

    #[test]
    fn a_serving_authority_validates_and_reserves() {
        let (authority, grant, timeline, token) = quarantine_fixture();
        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 0, 0),
            Ok(())
        );
        assert_eq!(
            authority.validate_location_subject_on_timeline(timeline, grant.subject_id, 0, 0),
            Ok(())
        );
        let revocation = sample_revoked(&grant);
        assert_eq!(
            authority.validate_revocation_on_timeline(timeline, &revocation),
            Ok(())
        );
        assert!(authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .is_ok());
        assert_eq!(authority.restore_from_history(timeline, &[]), Ok(()));
    }

    #[test]
    fn a_quarantined_authority_refuses_validation() {
        let (authority, grant, timeline, token) = quarantine_fixture();
        authority.quarantine();
        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 0, 0),
            Err(ConsentError::Quarantined)
        );
        assert_eq!(
            authority.validate_location_subject_on_timeline(timeline, grant.subject_id, 0, 0),
            Err(ConsentError::Quarantined)
        );
        assert_eq!(
            authority.validate_revocation_on_timeline(timeline, &sample_revoked(&grant)),
            Err(ConsentError::Quarantined)
        );
    }

    #[test]
    fn a_quarantined_authority_refuses_reservation_and_restore() {
        let (authority, grant, timeline, _) = quarantine_fixture();
        authority.quarantine();
        assert_eq!(
            authority
                .begin_revocation_on_timeline(timeline, &sample_revoked(&grant))
                .err(),
            Some(ConsentError::Quarantined)
        );
        assert_eq!(
            authority.restore_from_history(timeline, &[]),
            Err(ConsentCodecError::Quarantined)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn the_entire_gateway_consent_namespace_is_reserved() {
        assert!(is_consent_event_type(&Kind::new(
            EVENT_TYPE_CONSENT_GRANTED_V1
        )));
        assert!(is_consent_event_type(&Kind::new(
            EVENT_TYPE_CONSENT_REVOKED_V1
        )));
        assert!(is_consent_event_type(&Kind::new("consent.unknown.v1")));
        assert!(!is_consent_event_type(&Kind::new("world.observation.v1")));
    }

    // -- ConsentGrantedV1 --

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_round_trip() {
        let g = sample_granted();
        let bytes = g.encode().test_ok();
        let d = ConsentGrantedV1::decode(&bytes).test_ok();
        assert_eq!(d.subject_id, g.subject_id);
        assert_eq!(d.grantee_id, g.grantee_id);
        assert_eq!(d.purpose, g.purpose);
        assert_eq!(d.modalities, g.modalities);
        assert_eq!(d.min_geo_resolution, g.min_geo_resolution);
        assert_eq!(d.fork_permitted, g.fork_permitted);
        assert_eq!(d.export_permitted, g.export_permitted);
        assert_eq!(d.retention_days, g.retention_days);
        assert_eq!(d.expiry_secs, g.expiry_secs);
        assert_eq!(d.grant_seq, g.grant_seq);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_all_modalities() {
        let mut g = sample_granted();
        g.modalities = MODALITY_LOCATION | MODALITY_PERSONA | MODALITY_MODEL_FIT | MODALITY_EXPORT;
        g.export_permitted = true;
        let bytes = g.encode().test_ok();
        let d = ConsentGrantedV1::decode(&bytes).test_ok();
        assert_eq!(d.modalities, 0x0F);
        assert!(d.export_permitted);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_non_zero_expiry() {
        let mut g = sample_granted();
        g.expiry_secs = 86_400;
        let bytes = g.encode().test_ok();
        let d = ConsentGrantedV1::decode(&bytes).test_ok();
        assert_eq!(d.expiry_secs, 86_400);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_purpose_too_long_rejected() {
        let mut g = sample_granted();
        g.purpose = "x".repeat(MAX_PURPOSE_BYTES + 1);
        assert!(matches!(
            g.encode(),
            Err(ConsentCodecError::PurposeTooLong { .. })
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_accepts_a_purpose_at_the_documented_byte_limit() {
        let mut grant = sample_granted();
        grant.purpose = "x".repeat(MAX_PURPOSE_BYTES);

        let encoded = grant.encode().test_ok();
        assert_eq!(ConsentGrantedV1::decode(&encoded).test_ok(), grant);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_magic_rejected() {
        let g = sample_granted();
        let mut bytes = g.encode().test_ok().as_slice().to_vec();
        // byte[2] is the first payload byte of the magic bstr
        bytes[2] = b'X';
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(bytes)),
            Err(ConsentCodecError::WrongMagic)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_trailing_bytes_rejected() {
        let g = sample_granted();
        let mut bytes = g.encode().test_ok().as_slice().to_vec();
        bytes.push(0x00);
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(bytes)),
            Err(ConsentCodecError::TrailingBytes)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_non_canonical_array_encoding_is_rejected() {
        let grant = sample_granted();
        let canonical = grant.encode().test_ok();
        let mut non_canonical = vec![0x98, 12];
        non_canonical.extend_from_slice(&canonical.as_slice()[1..]);
        assert_eq!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(non_canonical)).test_err(),
            ConsentCodecError::NonCanonicalEncoding
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_version_rejected() {
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[1] = Value::Integer(99_i64.into());
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongVersion)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_array_length_rejected() {
        let truncated = Value::Array(vec![
            Value::Bytes(b"CGV1".to_vec()),
            Value::Integer(1.into()),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&truncated, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongArrayLength)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_root_non_array_rejected() {
        let scalar = Value::Integer(42.into());
        let mut buf = Vec::new();
        ciborium::into_writer(&scalar, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::CborError)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_field_type_for_subject_id() {
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[2] = Value::Integer(42.into());
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_length_bytes_for_subject_id() {
        // decode_id rejects bstr that is not exactly 16 bytes
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[2] = Value::Bytes(vec![0u8; 15]); // wrong length (15 not 16)
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_field_type_for_fork_permitted() {
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[7] = Value::Integer(1.into()); // integer not bool
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_field_type_for_retention_days() {
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[9] = Value::Text("not_u16".to_owned());
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_field_type_for_expiry_secs() {
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[10] = Value::Text("not_u32".to_owned());
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_wrong_field_type_for_modalities() {
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            // modalities is at index 5; put a text value there
            items[5] = Value::Text("not_a_u8".to_owned());
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_purpose_wrong_type_rejected() {
        let g = sample_granted();
        let bytes = g.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[4] = Value::Integer(99.into()); // purpose should be tstr
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_decoding_rejects_overlong_purpose_and_unknown_bounds() {
        let grant = sample_granted();
        let bytes = grant.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut value: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(items) = &mut value {
            items[4] = Value::Text("x".repeat(MAX_PURPOSE_BYTES + 1));
        }
        let mut overlong = Vec::new();
        ciborium::into_writer(&value, &mut overlong).test_ok();
        assert!(matches!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(overlong)),
            Err(ConsentCodecError::PurposeTooLong { .. })
        ));

        let mut value: Value = ciborium::from_reader(&mut std::io::Cursor::new(bytes)).test_ok();
        if let Value::Array(items) = &mut value {
            items[5] = Value::Integer(0x10_u8.into());
        }
        let mut out_of_bounds = Vec::new();
        ciborium::into_writer(&value, &mut out_of_bounds).test_ok();
        assert_eq!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(out_of_bounds)).test_err(),
            ConsentCodecError::FieldOutOfBounds
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_granted_decoding_rejects_an_excessive_geo_resolution() {
        let grant = sample_granted();
        let bytes = grant.encode().test_ok().as_slice().to_vec();
        let mut value: Value = ciborium::from_reader(&mut std::io::Cursor::new(bytes)).test_ok();
        if let Value::Array(items) = &mut value {
            items[6] = Value::Integer(2_u8.into());
        }
        let mut encoded = Vec::new();
        ciborium::into_writer(&value, &mut encoded).test_ok();

        assert_eq!(
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(encoded)).test_err(),
            ConsentCodecError::FieldOutOfBounds
        );
    }

    // -- ConsentRevokedV1 --

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_revoked_round_trip() {
        let g = sample_granted();
        let r = sample_revoked(&g);
        let bytes = r.encode().test_ok();
        let d = ConsentRevokedV1::decode(&bytes).test_ok();
        assert_eq!(d.subject_id, r.subject_id);
        assert_eq!(d.grantee_id, r.grantee_id);
        assert_eq!(d.grant_seq, r.grant_seq);
        assert_eq!(d.fence_seq, r.fence_seq);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_revoked_rejects_non_advancing_timeline_coordinates() {
        let g = sample_granted();
        let mut r = sample_revoked(&g);
        r.fence_seq = 0;
        assert_eq!(r.encode().test_err(), ConsentCodecError::FieldOutOfBounds);

        r.grant_seq = 0;
        let bytes = {
            let arr = Value::Array(vec![
                cbor_bytes(&MAGIC_CRV1),
                cbor_u8(VERSION_V1),
                cbor_id(r.subject_id),
                cbor_id(r.grantee_id),
                cbor_u64(r.grant_seq),
                cbor_u64(r.fence_seq),
            ]);
            CanonicalBytes::from_vec(cbor_encode(&arr).test_ok())
        };
        assert_eq!(
            ConsentRevokedV1::decode(&bytes).test_err(),
            ConsentCodecError::FieldOutOfBounds
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_revoked_wrong_magic_rejected() {
        let g = sample_granted();
        let r = sample_revoked(&g);
        let mut bytes = r.encode().test_ok().as_slice().to_vec();
        bytes[2] = b'X';
        assert!(matches!(
            ConsentRevokedV1::decode(&CanonicalBytes::from_vec(bytes)),
            Err(ConsentCodecError::WrongMagic)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_revoked_trailing_bytes_rejected() {
        let g = sample_granted();
        let r = sample_revoked(&g);
        let mut bytes = r.encode().test_ok().as_slice().to_vec();
        bytes.push(0xFF);
        assert!(matches!(
            ConsentRevokedV1::decode(&CanonicalBytes::from_vec(bytes)),
            Err(ConsentCodecError::TrailingBytes)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_revoked_wrong_array_length_rejected() {
        let truncated = Value::Array(vec![Value::Bytes(b"CRV1".to_vec())]);
        let mut buf = Vec::new();
        ciborium::into_writer(&truncated, &mut buf).test_ok();
        assert!(matches!(
            ConsentRevokedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongArrayLength)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_revoked_root_non_array_rejected() {
        let scalar = Value::Bool(false);
        let mut buf = Vec::new();
        ciborium::into_writer(&scalar, &mut buf).test_ok();
        assert!(matches!(
            ConsentRevokedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::CborError)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_revoked_wrong_field_type_for_fence_seq() {
        let g = sample_granted();
        let r = sample_revoked(&g);
        let bytes = r.encode().test_ok().as_slice().to_vec();
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let mut val: Value = ciborium::from_reader(&mut cursor).test_ok();
        if let Value::Array(ref mut items) = val {
            items[5] = Value::Text("not_a_u64".to_owned());
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&val, &mut buf).test_ok();
        assert!(matches!(
            ConsentRevokedV1::decode(&CanonicalBytes::from_vec(buf)),
            Err(ConsentCodecError::WrongFieldType)
        ));
    }

    // -- ConsentCapabilityToken --

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn token_from_grant_starts_with_max_fence_seq() {
        let g = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (_, token) = record_test_grant(&authority, &g);
        assert!(token.is_valid_at(u64::MAX - 1));
        assert!(!token.is_valid_at(u64::MAX));
        assert_eq!(token.grant_seq, g.grant_seq);
        assert_eq!(token.modalities, g.modalities);
        assert_eq!(token.subject_id, g.subject_id);
        assert_eq!(token.grantee_id, g.grantee_id);
        assert_eq!(token.min_geo_resolution(), g.min_geo_resolution);
        assert_eq!(token.fork_permitted(), g.fork_permitted);
        assert_eq!(token.export_permitted(), g.export_permitted);
        assert_eq!(token.retention_days(), g.retention_days);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn token_policy_accessors_and_success_boundaries_preserve_grant() {
        let timeline = TimelineId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let mut grant = sample_granted();
        grant.modalities = MODALITY_PERSONA;
        grant.min_geo_resolution = 0;
        grant.fork_permitted = false;
        grant.export_permitted = true;
        grant.retention_days = 7;
        let token = authority.record_grant_on_timeline(timeline, &grant);

        assert_eq!(token.min_geo_resolution(), 0);
        assert!(!token.fork_permitted());
        assert!(token.export_permitted());
        assert_eq!(token.retention_days(), 7);
        assert!(token
            .authorize_event_type(&Kind::new("persona.update.v1"))
            .is_ok());
        assert!(token
            .authorize_event_type(&Kind::new("retention.extend.v1"))
            .is_ok());

        let mut no_modalities = grant;
        no_modalities.modalities = 0;
        no_modalities.grant_seq = 2;
        let no_modalities_token = authority.record_grant_on_timeline(timeline, &no_modalities);
        assert_eq!(
            no_modalities_token.authorize_event_type(&Kind::new("persona.update.v1")),
            Err(ConsentError::ModalityNotGranted)
        );
    }

    #[test]
    fn required_modality_covers_both_geographic_prefixes() {
        assert_eq!(
            required_modality_for_event(&Kind::new("geo.location.v1")),
            MODALITY_LOCATION
        );
        assert_eq!(
            required_modality_for_event(&Kind::new("location.coordinate.v1")),
            MODALITY_LOCATION
        );
    }

    #[test]
    fn consent_sensitive_types_are_modality_fork_and_retention_types() {
        for sensitive in [
            "persona.prediction",
            "geo.location.v1",
            "timeline.fork.v1",
            "retention.extend.v1",
        ] {
            assert!(
                is_consent_sensitive_event_type(&Kind::new(sensitive)),
                "{sensitive}"
            );
        }
        for ordinary in [
            "eval.prediction",
            "timeline.forked",
            "retention",
            "agent.action",
        ] {
            assert!(
                !is_consent_sensitive_event_type(&Kind::new(ordinary)),
                "{ordinary}"
            );
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn token_is_valid_before_fence_seq() {
        let g = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (_, token) = record_test_grant(&authority, &g);
        assert!(token.is_valid_at(0));
        assert!(token.is_valid_at(u64::MAX - 1));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn token_is_invalid_at_or_after_fence_seq() {
        let g = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (_, mut token) = record_test_grant(&authority, &g);
        let mut revocation = sample_revoked(&g);
        revocation.fence_seq = 100;
        token.invalidate_with(&revocation).test_ok();
        assert!(!token.is_valid_at(100));
        assert!(!token.is_valid_at(200));
        assert!(token.is_valid_at(99));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn matching_revocation_only_tightens_a_token_fence() {
        let grant = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (_, mut token) = record_test_grant(&authority, &grant);
        let revocation = sample_revoked(&grant);
        assert!(token.invalidate_with(&revocation).is_ok());
        assert!(!token.is_valid_at(revocation.fence_seq));
        let later = ConsentRevokedV1 {
            fence_seq: revocation.fence_seq + 1,
            ..revocation
        };
        assert!(token.invalidate_with(&later).is_ok());
        assert!(!token.is_valid_at(100));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn nonmatching_revocation_is_not_applied() {
        let grant = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (_, mut token) = record_test_grant(&authority, &grant);
        let mut revocation = sample_revoked(&grant);
        revocation.grant_seq += 1;
        assert_eq!(
            token.invalidate_with(&revocation),
            Err(ConsentError::NoConsent)
        );
        assert!(token.is_valid_at(u64::MAX - 1));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn revocation_must_match_every_token_identity_component() {
        let grant = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (_, mut token) = record_test_grant(&authority, &grant);

        let mut wrong_subject = sample_revoked(&grant);
        wrong_subject.subject_id = EntityId::new();
        assert_eq!(
            token.clone().invalidate_with(&wrong_subject),
            Err(ConsentError::NoConsent)
        );

        let mut wrong_grantee = sample_revoked(&grant);
        wrong_grantee.grantee_id = EntityId::new();
        assert_eq!(
            token.invalidate_with(&wrong_grantee),
            Err(ConsentError::NoConsent)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn host_authority_revalidates_its_exact_session_at_expiry_and_revocation_fences() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let mut grant = sample_granted();
        grant.expiry_secs = 20;
        let (timeline, token) = record_test_grant(&authority, &grant);

        assert_eq!(token.grant_seq(), grant.grant_seq);

        assert!(authority
            .validate_on_timeline(timeline, &token, 1, 19)
            .is_ok());
        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 1, 20),
            Err(ConsentError::Expired)
        );
        assert_eq!(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                .validate_on_timeline(timeline, &token, 1, 19),
            Err(ConsentError::NoConsent)
        );

        let revocation = ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 2,
        };
        assert!(authority
            .validate_revocation_on_timeline(timeline, &revocation)
            .is_ok());
        assert!(authority
            .record_revocation_on_timeline(timeline, &revocation)
            .is_ok());
        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 2, 19),
            Err(ConsentError::Revoked)
        );
        assert_eq!(
            authority.validate_revocation_on_timeline(
                timeline,
                &ConsentRevokedV1 {
                    grant_seq: grant.grant_seq + 1,
                    ..revocation
                },
            ),
            Err(ConsentError::NoConsent)
        );
    }

    #[test]
    fn host_authority_rejects_a_matching_token_at_its_fence() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = sample_granted();
        let (timeline, token) = record_test_grant(&authority, &grant);
        authority.fence_timeline_at(timeline, 5).test_ok();

        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 4, 0),
            Err(ConsentError::Revoked)
        );
    }

    #[test]
    fn host_authority_rejects_a_same_key_token_with_changed_authority_state() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = sample_granted();
        let (timeline, token) = record_test_grant(&authority, &grant);
        let mut changed = token;
        changed.fork_permitted = !changed.fork_permitted;

        assert_eq!(
            authority.validate_on_timeline(timeline, &changed, 0, 0),
            Err(ConsentError::Revoked)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn host_authority_rejects_a_changed_token_even_when_the_active_token_is_unfenced() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = sample_granted();
        let (timeline, token) = record_test_grant(&authority, &grant);
        let mut revocation = sample_revoked(&grant);
        revocation.fence_seq = 0;
        authority
            .record_revocation_on_timeline(timeline, &revocation)
            .test_ok();

        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 0, 0),
            Err(ConsentError::Revoked)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn default_authority_fails_closed_for_an_unrecorded_foreign_session() {
        let grant = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (timeline, token) = record_test_grant(&authority, &grant);
        assert_eq!(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                .validate_on_timeline(timeline, &token, 0, 0),
            Err(ConsentError::NoConsent)
        );
    }

    // -- ConsentGate --

    struct TestGate {
        token: ConsentCapabilityToken,
        fence_seq: u64,
    }

    impl ConsentGate for TestGate {
        fn check_consent(
            &self,
            _timeline_id: TimelineId,
            _subject: EntityId,
            event_type: &Kind,
            timeline_head: u64,
            _now_secs: u64,
        ) -> Result<ConsentCapabilityToken, ConsentError> {
            if event_type.as_str().starts_with("consent.") {
                return Err(ConsentError::ConsentEventsForbidden);
            }
            if self.fence_seq <= timeline_head {
                return Err(ConsentError::Revoked);
            }
            Ok(self.token.clone())
        }
    }

    fn test_gate(fence_seq: u64) -> TestGate {
        let g = sample_granted();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let (_, token) = record_test_grant(&authority, &g);
        TestGate { token, fence_seq }
    }

    impl TestGate {
        fn timeline(&self) -> TimelineId {
            self.token.timeline_id()
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_gate_allows_non_consent_event_within_fence() {
        let gate = test_gate(u64::MAX);
        assert!(gate
            .check_consent(
                gate.timeline(),
                EntityId::new(),
                &Kind::new("world.observation.v1"),
                50,
                0,
            )
            .is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_gate_forbids_consent_granted_events() {
        let gate = test_gate(u64::MAX);
        assert_eq!(
            gate.check_consent(
                gate.timeline(),
                EntityId::new(),
                &Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
                0,
                0
            )
            .test_err(),
            ConsentError::ConsentEventsForbidden
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_gate_forbids_consent_revoked_events() {
        let gate = test_gate(u64::MAX);
        assert_eq!(
            gate.check_consent(
                gate.timeline(),
                EntityId::new(),
                &Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
                0,
                0
            )
            .test_err(),
            ConsentError::ConsentEventsForbidden
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_gate_rejects_when_fence_exceeded() {
        let gate = test_gate(100);
        assert_eq!(
            gate.check_consent(
                gate.timeline(),
                EntityId::new(),
                &Kind::new("world.observation.v1"),
                100, // head == fence -> invalid
                0
            )
            .test_err(),
            ConsentError::Revoked
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_gate_allows_just_before_fence() {
        let gate = test_gate(100);
        assert!(gate
            .check_consent(
                gate.timeline(),
                EntityId::new(),
                &Kind::new("persona.update.v1"),
                99,
                0,
            )
            .is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn timeline_bound_authority_rejects_wrong_subject_timeline_and_session() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let token = authority.record_grant_on_timeline(timeline, &grant);

        assert!(authority
            .check_consent(
                timeline,
                grant.subject_id,
                &Kind::new("world.observation.v1"),
                0,
                0,
            )
            .is_ok());
        assert_eq!(
            authority.check_consent(
                TimelineId::new(),
                grant.subject_id,
                &Kind::new("world.observation.v1"),
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );
        assert_eq!(
            authority.check_consent(
                timeline,
                EntityId::new(),
                &Kind::new("world.observation.v1"),
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );

        let mut missing = token;
        missing.grant_seq += 1;
        assert_eq!(
            authority.validate_on_timeline(timeline, &missing, 0, 0),
            Err(ConsentError::NoConsent)
        );

        let wrong_timeline_revocation = sample_revoked(&grant);
        assert_eq!(
            authority.record_revocation_on_timeline(TimelineId::new(), &wrong_timeline_revocation,),
            Err(ConsentError::NoConsent)
        );

        let wrong_session_revocation = ConsentRevokedV1 {
            grant_seq: grant.grant_seq + 1,
            ..wrong_timeline_revocation
        };
        assert_eq!(
            authority.record_revocation_on_timeline(timeline, &wrong_session_revocation),
            Err(ConsentError::NoConsent)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn revocation_reservation_blocks_protected_append_until_commit() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let revocation = ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 1,
        };
        let started = std::sync::Arc::new(std::sync::Barrier::new(2));
        let release = std::sync::Arc::new(std::sync::Barrier::new(2));
        let revoking_authority = authority.clone();
        let revoking_started = started.clone();
        let revoking_release = release.clone();
        let handle = std::thread::spawn(move || {
            let reservation = revoking_authority
                .begin_revocation_on_timeline(timeline, &revocation)
                .test_ok();
            revoking_started.wait();
            revoking_release.wait();
            revoking_authority.commit_revocation(reservation).test_ok();
        });

        started.wait();
        let mut append_count = 0;
        let error = authority
            .with_token_fence(timeline, &token, 0, 0, &mut || append_count += 1)
            .test_err();
        assert_eq!(error, ConsentError::Revoked);
        assert_eq!(append_count, 0);
        release.wait();
        assert!(handle.join().is_ok());
        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 1, 0),
            Err(ConsentError::Revoked)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn cancelled_revocation_future_restores_the_capability_fence() {
        use std::future::Future as _;

        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let revocation = ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 1,
        };
        let future_authority = authority.clone();
        let mut future = Box::pin(async move {
            let reservation = future_authority
                .begin_revocation_on_timeline(timeline, &revocation)
                .test_ok();
            std::future::pending::<()>().await;
            future_authority.commit_revocation(reservation).test_ok();
        });
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        assert!(matches!(
            future.as_mut().poll(&mut context),
            std::task::Poll::Pending
        ));
        drop(future);

        assert!(authority
            .validate_on_timeline(timeline, &token, 0, 0)
            .is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn restore_from_history_rebuilds_and_revokes_timeline_sessions() {
        fn event(event_type: &str, payload: CanonicalBytes, entity: EntityId, seq: u64) -> Event {
            Event {
                id: EventId::new(),
                entity,
                event_type: Kind::new(event_type),
                payload,
                wall_time: WallTime::from_micros(1),
                seq: crate::clock::Seq::from_u64(seq),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            }
        }

        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let grant_payload = grant.encode().test_ok();
        let revocation = sample_revoked(&grant);
        let revocation_payload = revocation.encode().test_ok();

        authority
            .restore_from_history(
                timeline,
                &[
                    event(
                        EVENT_TYPE_CONSENT_GRANTED_V1,
                        grant_payload,
                        grant.subject_id,
                        grant.grant_seq,
                    ),
                    event(
                        "world.observation.v1",
                        CanonicalBytes::from_static(b"ignored"),
                        EntityId::new(),
                        1,
                    ),
                ],
            )
            .test_ok();
        let token = authority
            .check_consent(
                timeline,
                grant.subject_id,
                &Kind::new("world.observation.v1"),
                0,
                0,
            )
            .test_ok();

        authority
            .restore_from_history(
                timeline,
                &[
                    event(
                        EVENT_TYPE_CONSENT_GRANTED_V1,
                        grant.encode().test_ok(),
                        grant.subject_id,
                        grant.grant_seq,
                    ),
                    event(
                        EVENT_TYPE_CONSENT_REVOKED_V1,
                        revocation_payload,
                        revocation.subject_id,
                        revocation.fence_seq,
                    ),
                ],
            )
            .test_ok();
        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 100, 0),
            Err(ConsentError::Revoked)
        );
        assert_eq!(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                .restore_from_history(
                    timeline,
                    &[event(
                        EVENT_TYPE_CONSENT_REVOKED_V1,
                        CanonicalBytes::from_static(b"malformed"),
                        revocation.subject_id,
                        revocation.fence_seq,
                    )],
                )
                .test_err(),
            ConsentCodecError::CborError
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn restore_from_history_rejects_unknown_consent_schema_versions() {
        fn event(event_type: &str, payload: CanonicalBytes, entity: EntityId, seq: u64) -> Event {
            Event {
                id: EventId::new(),
                entity,
                event_type: Kind::new(event_type),
                payload,
                wall_time: WallTime::from_micros(1),
                seq: crate::clock::Seq::from_u64(seq),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            }
        }

        let grant = sample_granted();
        let result = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
            .restore_from_history(
                TimelineId::new(),
                &[event(
                    "consent.unknown.v1",
                    grant.encode().test_ok(),
                    grant.subject_id,
                    grant.grant_seq,
                )],
            );
        assert_eq!(result.test_err(), ConsentCodecError::WrongVersion);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn restore_from_history_rejects_an_unmatched_revocation() {
        fn event(payload: CanonicalBytes, entity: EntityId, seq: u64) -> Event {
            Event {
                id: EventId::new(),
                entity,
                event_type: Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
                payload,
                wall_time: WallTime::from_micros(1),
                seq: crate::clock::Seq::from_u64(seq),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            }
        }

        let grant = sample_granted();
        let timeline = TimelineId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let mut revocation = sample_revoked(&grant);
        revocation.grant_seq = revocation.grant_seq.saturating_add(1);
        let error = authority
            .restore_from_history(
                timeline,
                &[event(
                    revocation.encode().test_ok(),
                    revocation.subject_id,
                    revocation.fence_seq,
                )],
            )
            .test_err();
        assert_eq!(error, ConsentCodecError::UnmatchedRevocation);
        assert!(authority
            .validate_on_timeline(timeline, &token, 0, 0)
            .is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn restore_from_history_rejects_coordinate_mismatches() {
        fn event(event_type: &str, payload: CanonicalBytes, entity: EntityId, seq: u64) -> Event {
            Event {
                id: EventId::new(),
                entity,
                event_type: Kind::new(event_type),
                payload,
                wall_time: WallTime::from_micros(1),
                seq: crate::clock::Seq::from_u64(seq),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            }
        }

        let timeline = TimelineId::new();
        let grant = sample_granted();
        let grant_payload = grant.encode().test_ok();
        assert_eq!(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                .restore_from_history(
                    timeline,
                    &[event(
                        EVENT_TYPE_CONSENT_GRANTED_V1,
                        grant_payload,
                        EntityId::new(),
                        grant.grant_seq,
                    )],
                )
                .test_err(),
            ConsentCodecError::HistoryCoordinateMismatch
        );

        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let existing_timeline = TimelineId::new();
        let existing_grant = sample_granted();
        let existing_token = authority.record_grant_on_timeline(existing_timeline, &existing_grant);
        assert_eq!(
            authority
                .restore_from_history(
                    existing_timeline,
                    &[event(
                        EVENT_TYPE_CONSENT_GRANTED_V1,
                        existing_grant.encode().test_ok(),
                        EntityId::new(),
                        existing_grant.grant_seq,
                    )],
                )
                .test_err(),
            ConsentCodecError::HistoryCoordinateMismatch
        );
        assert!(authority
            .validate_on_timeline(existing_timeline, &existing_token, 0, 0)
            .is_ok());
        assert_eq!(
            authority
                .restore_from_history(
                    existing_timeline,
                    &[event(
                        EVENT_TYPE_CONSENT_GRANTED_V1,
                        CanonicalBytes::from_static(b"malformed"),
                        existing_grant.subject_id,
                        existing_grant.grant_seq,
                    )],
                )
                .test_err(),
            ConsentCodecError::CborError
        );
        assert!(authority
            .validate_on_timeline(existing_timeline, &existing_token, 0, 0)
            .is_ok());

        let revocation = sample_revoked(&grant);
        assert_eq!(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                .restore_from_history(
                    timeline,
                    &[event(
                        EVENT_TYPE_CONSENT_REVOKED_V1,
                        revocation.encode().test_ok(),
                        revocation.subject_id,
                        revocation.fence_seq + 1,
                    )],
                )
                .test_err(),
            ConsentCodecError::HistoryCoordinateMismatch
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_gate_enforces_known_event_modalities() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let mut grant = sample_granted();
        grant.modalities = MODALITY_LOCATION;
        let _token = authority.record_grant_on_timeline(timeline, &grant);

        assert_eq!(
            authority.check_consent(
                timeline,
                grant.subject_id,
                &Kind::new("persona.update.v1"),
                0,
                0,
            ),
            Err(ConsentError::ModalityNotGranted)
        );
        assert!(authority
            .check_consent(
                timeline,
                grant.subject_id,
                &Kind::new("geo.location.v1"),
                0,
                0,
            )
            .is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn public_authorization_never_borrows_a_sensitive_grant() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let _token = authority.record_grant_on_timeline(timeline, &grant);

        assert_eq!(
            authority.authorize_event(
                timeline,
                grant.subject_id,
                &Kind::new("persona.update.v1"),
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );
        assert_eq!(
            authority.authorize_event(
                timeline,
                grant.subject_id,
                &Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
                0,
                0,
            ),
            Err(ConsentError::ConsentEventsForbidden)
        );
        assert_eq!(
            authority.authorize_event(
                timeline,
                grant.subject_id,
                &Kind::new("retention.extend.v1"),
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );
        assert!(authority
            .authorize_event(
                timeline,
                grant.subject_id,
                &Kind::new("driver.observation.v1"),
                0,
                0,
            )
            .is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_token_enforces_durable_policy_flags() {
        let timeline = TimelineId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let mut denied_grant = sample_granted();
        denied_grant.modalities = MODALITY_EXPORT;
        let denied_token = authority.record_grant_on_timeline(timeline, &denied_grant);
        assert_eq!(
            denied_token.authorize_event_type(&Kind::new("export.bundle.v1")),
            Err(ConsentError::ExportNotPermitted)
        );
        assert_eq!(
            authority.check_consent(
                timeline,
                denied_grant.subject_id,
                &Kind::new("export.bundle.v1"),
                0,
                0,
            ),
            Err(ConsentError::ExportNotPermitted)
        );

        let mut full_grant = sample_granted();
        full_grant.modalities =
            MODALITY_LOCATION | MODALITY_PERSONA | MODALITY_MODEL_FIT | MODALITY_EXPORT;
        full_grant.export_permitted = true;
        let full_token = authority.record_grant_on_timeline(timeline, &full_grant);
        assert!(full_token
            .authorize_event_type(&Kind::new("timeline.fork.v1"))
            .is_ok());
        assert!(full_token.authorize_geo_resolution(1).is_ok());
        assert!(full_token.authorize_retention(30).is_ok());
        assert_eq!(
            full_token.authorize_retention(31),
            Err(ConsentError::RetentionNotPermitted)
        );
        assert!(authority
            .check_consent(
                timeline,
                full_grant.subject_id,
                &Kind::new("model.fit.v1"),
                0,
                0,
            )
            .is_ok());
        assert!(authority
            .check_consent(
                timeline,
                full_grant.subject_id,
                &Kind::new("export.bundle.v1"),
                0,
                0,
            )
            .is_ok());

        let mut constrained_grant = sample_granted();
        constrained_grant.fork_permitted = false;
        constrained_grant.min_geo_resolution = 1;
        constrained_grant.retention_days = 0;
        let constrained_token = authority.record_grant_on_timeline(timeline, &constrained_grant);
        assert_eq!(
            constrained_token.authorize_event_type(&Kind::new("timeline.fork.v1")),
            Err(ConsentError::ForkNotPermitted)
        );
        assert_eq!(
            constrained_token.authorize_geo_resolution(0),
            Err(ConsentError::GeoResolutionNotPermitted)
        );
        assert_eq!(
            constrained_token.authorize_retention(2),
            Err(ConsentError::RetentionNotPermitted)
        );
        assert_eq!(
            authority.check_consent(
                timeline,
                constrained_grant.subject_id,
                &Kind::new("retention.extend.v1"),
                0,
                0,
            ),
            Err(ConsentError::RetentionNotPermitted)
        );
        assert!(authority
            .check_consent(
                timeline,
                full_grant.subject_id,
                &Kind::new("location.coordinate.v1"),
                0,
                0,
            )
            .is_ok());
        assert!(authority
            .check_consent(
                timeline,
                constrained_grant.subject_id,
                &Kind::new("world.observation.v1"),
                0,
                0,
            )
            .is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn authority_policy_and_projection_seams_fail_closed() {
        struct PermissiveGate;

        impl ConsentGate for PermissiveGate {
            fn check_consent(
                &self,
                _: TimelineId,
                _: EntityId,
                _: &Kind,
                _: u64,
                _: u64,
            ) -> Result<ConsentCapabilityToken, ConsentError> {
                Err(ConsentError::NoConsent)
            }

            fn validate_token(
                &self,
                _: TimelineId,
                _: &ConsentCapabilityToken,
                _: u64,
                _: u64,
            ) -> Result<(), ConsentError> {
                Ok(())
            }
        }

        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let mut grant = sample_granted();
        grant.modalities = MODALITY_LOCATION;
        grant.fork_permitted = false;
        grant.retention_days = 0;
        let token = authority.record_grant_on_timeline(timeline, &grant);

        assert_eq!(
            token.authorize_event_type(&Kind::new("persona.update.v1")),
            Err(ConsentError::ModalityNotGranted)
        );
        assert_eq!(
            token.authorize_event_type(&Kind::new("retention.extend.v1")),
            Err(ConsentError::RetentionNotPermitted)
        );
        assert_eq!(
            authority.check_consent(
                timeline,
                grant.subject_id,
                &Kind::new("timeline.fork.v1"),
                0,
                0,
            ),
            Err(ConsentError::ForkNotPermitted)
        );
        assert_eq!(
            authority.check_consent(
                timeline,
                grant.subject_id,
                &Kind::new("consent.revoked.v1"),
                0,
                0,
            ),
            Err(ConsentError::ConsentEventsForbidden)
        );
        assert_eq!(
            ConsentGate::authorize_projection(&authority, timeline, EntityId::new(), 0, 0, &token,),
            Err(ConsentError::NoConsent)
        );
        let other_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let other_token = other_authority.record_grant_on_timeline(timeline, &grant);
        assert_eq!(
            ConsentGate::with_token_fence(&authority, timeline, &other_token, 0, 0, &mut || {},),
            Err(ConsentError::NoConsent)
        );

        let gate = PermissiveGate;
        let mut append_count = 0;
        ConsentGate::with_token_fence(&gate, timeline, &token, 0, 0, &mut || append_count += 1)
            .test_ok();
        assert_eq!(append_count, 1);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn authority_reservation_error_seams_fail_closed() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let _token = authority.record_grant_on_timeline(timeline, &grant);

        let revocation = ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 1,
        };
        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok();
        assert_eq!(
            authority
                .begin_revocation_on_timeline(timeline, &revocation)
                .test_err(),
            ConsentError::Revoked
        );
        assert!(authority.abort_revocation(reservation));

        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok();
        let _token = authority.record_grant_on_timeline(timeline, &grant);
        assert_eq!(reservation.commit_durable(), Err(ConsentError::NoConsent));

        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok();
        let other_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        assert_eq!(
            other_authority.commit_revocation(reservation),
            Err(ConsentError::NoConsent)
        );

        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok();
        assert!(!other_authority.abort_revocation(reservation));
        assert_eq!(
            authority.validate_revocation_on_timeline(TimelineId::new(), &revocation),
            Err(ConsentError::NoConsent)
        );

        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok();
        authority.restore_from_history(timeline, &[]).test_ok();
        assert_eq!(reservation.commit_durable(), Err(ConsentError::NoConsent));
    }

    #[test]
    fn abort_durable_reports_when_the_reservation_was_already_rolled_back() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let _token = authority.record_grant_on_timeline(timeline, &grant);
        let revocation = sample_revoked(&grant);
        let mut reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok();
        reservation.rollback();

        assert!(!reservation.abort_durable());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_gate_rejects_an_expired_grant_at_check_time() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let mut grant = sample_granted();
        grant.expiry_secs = 10;
        let _token = authority.record_grant_on_timeline(timeline, &grant);

        assert_eq!(
            authority.check_consent(
                timeline,
                grant.subject_id,
                &Kind::new("world.observation.v1"),
                0,
                10,
            ),
            Err(ConsentError::Expired)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn restore_from_history_rejects_an_oversized_history_before_decoding() {
        let event = Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("world.observation.v1"),
            payload: CanonicalBytes::from_static(b"ignored"),
            wall_time: WallTime::from_micros(1),
            seq: crate::clock::Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        };
        let events = vec![event; MAX_CONSENT_HISTORY_EVENTS + 1];

        assert_eq!(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                .restore_from_history(TimelineId::new(), &events),
            Err(ConsentCodecError::HistoryTooLong {
                count: MAX_CONSENT_HISTORY_EVENTS + 1,
            })
        );
    }

    #[test]
    fn restore_from_history_accepts_the_history_limit() {
        let event = Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("world.observation.v1"),
            payload: CanonicalBytes::from_static(b"ignored"),
            wall_time: WallTime::from_micros(1),
            seq: crate::clock::Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        };
        let events = vec![event; MAX_CONSENT_HISTORY_EVENTS];

        assert_eq!(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                .restore_from_history(TimelineId::new(), &events),
            Ok(())
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn default_consent_gate_token_validation_fails_closed() {
        let gate = test_gate(u64::MAX);
        assert_eq!(
            gate.validate_token(gate.timeline(), &gate.token, 0, 0),
            Err(ConsentError::NoConsent)
        );
    }

    struct FenceGate;

    impl ConsentGate for FenceGate {
        fn check_consent(
            &self,
            _: TimelineId,
            _: EntityId,
            _: &Kind,
            _: u64,
            _: u64,
        ) -> Result<ConsentCapabilityToken, ConsentError> {
            Err(ConsentError::NoConsent)
        }

        fn fence_timeline_at(&self, _: TimelineId, _: u64) -> Result<(), ConsentError> {
            Ok(())
        }

        fn fence_subject_at(&self, _: TimelineId, _: EntityId, _: u64) -> Result<(), ConsentError> {
            Ok(())
        }
    }

    #[test]
    fn default_gate_control_seams_fail_closed_before_append() {
        struct DefaultGate;

        impl ConsentGate for DefaultGate {
            fn check_consent(
                &self,
                _: TimelineId,
                _: EntityId,
                _: &Kind,
                _: u64,
                _: u64,
            ) -> Result<ConsentCapabilityToken, ConsentError> {
                Err(ConsentError::NoConsent)
            }
        }

        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let gate = DefaultGate;

        assert_eq!(
            gate.authorize_event(
                timeline,
                grant.subject_id,
                &Kind::new("world.observation.v1"),
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );
        assert_eq!(
            gate.authorize_projection(timeline, grant.subject_id, 0, 0, &token),
            Err(ConsentError::NoConsent)
        );
        assert_eq!(
            gate.authorize_projection(timeline, EntityId::new(), 0, 0, &token),
            Err(ConsentError::NoConsent)
        );

        let appended = std::cell::Cell::new(false);
        let mut append = || appended.set(true);
        assert_eq!(
            gate.with_revocation_fence(timeline, None, 1, &mut append),
            Err(ConsentError::NoConsent)
        );
        assert!(!appended.get());
        assert_eq!(
            gate.with_revocation_fence(timeline, Some(grant.subject_id), 1, &mut append,),
            Err(ConsentError::NoConsent)
        );
        assert!(!appended.get());
        assert_eq!(
            gate.with_token_fence(timeline, &token, 0, 0, &mut append),
            Err(ConsentError::NoConsent)
        );
        assert!(!appended.get());

        let fence_gate = FenceGate;
        assert_eq!(
            fence_gate.authorize_event(
                timeline,
                grant.subject_id,
                &Kind::new("world.observation.v1"),
                0,
                0,
            ),
            Err(ConsentError::NoConsent)
        );
        assert!(fence_gate
            .with_revocation_fence(timeline, None, 1, &mut append)
            .is_ok());
        assert!(fence_gate
            .with_revocation_fence(timeline, Some(grant.subject_id), 1, &mut append)
            .is_ok());
        assert!(appended.get());
    }

    #[test]
    fn authority_fence_seams_invalidate_matching_capabilities() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let first = sample_granted();
        let mut second = sample_granted();
        second.subject_id = EntityId::new();
        let first_token = authority.record_grant_on_timeline(timeline, &first);
        let second_token = authority.record_grant_on_timeline(timeline, &second);

        assert!(authority
            .fence_subject_at(timeline, first.subject_id, 5)
            .is_ok());
        assert!(authority
            .validate_token(timeline, &first_token, 5, 0)
            .is_err());
        assert!(authority
            .validate_token(timeline, &second_token, 4, 0)
            .is_ok());

        assert!(authority.fence_timeline_at(timeline, 5).is_ok());
        assert!(authority
            .validate_token(timeline, &second_token, 5, 0)
            .is_err());
    }

    #[test]
    fn revocation_fence_scopes_subject_before_durable_append() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let first = sample_granted();
        let mut second = sample_granted();
        second.subject_id = EntityId::new();
        let first_token = authority.record_grant_on_timeline(timeline, &first);
        let second_token = authority.record_grant_on_timeline(timeline, &second);

        let mut appended = false;
        authority
            .with_revocation_fence(timeline, Some(first.subject_id), 5, &mut || {
                appended = true;
            })
            .test_ok();
        assert!(appended);
        assert_eq!(
            authority.validate_on_timeline(timeline, &first_token, 4, 0),
            Err(ConsentError::Revoked)
        );
        assert!(authority
            .validate_on_timeline(timeline, &second_token, 4, 0)
            .is_ok());
    }

    #[test]
    fn public_restore_decodes_revocation_history() {
        fn event(event_type: &str, entity: EntityId, payload: CanonicalBytes, seq: u64) -> Event {
            Event {
                id: EventId::new(),
                entity,
                event_type: Kind::new(event_type),
                payload,
                wall_time: WallTime::from_micros(1),
                seq: crate::clock::Seq::from_u64(seq),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            }
        }

        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = sample_granted();
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let revocation = sample_revoked(&grant);
        authority
            .restore_from_history(
                timeline,
                &[
                    event(
                        EVENT_TYPE_CONSENT_GRANTED_V1,
                        grant.subject_id,
                        grant.encode().test_ok(),
                        grant.grant_seq,
                    ),
                    event(
                        EVENT_TYPE_CONSENT_REVOKED_V1,
                        revocation.subject_id,
                        revocation.encode().test_ok(),
                        revocation.fence_seq,
                    ),
                ],
            )
            .test_ok();

        assert_eq!(
            authority.validate_on_timeline(timeline, &token, 100, 0),
            Err(ConsentError::Revoked)
        );
    }

    #[test]
    fn public_timeline_fence_invalidates_all_active_subjects() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let first = sample_granted();
        let mut second = sample_granted();
        second.subject_id = EntityId::new();
        let first_token = authority.record_grant_on_timeline(timeline, &first);
        let second_token = authority.record_grant_on_timeline(timeline, &second);
        let append_count = std::cell::Cell::new(0);

        authority
            .with_revocation_fence(timeline, None, 5, &mut || {
                append_count.set(append_count.get() + 1);
            })
            .test_ok();

        assert_eq!(append_count.get(), 1);
        assert_eq!(
            authority.validate_on_timeline(timeline, &first_token, 4, 0),
            Err(ConsentError::Revoked)
        );
        assert_eq!(
            authority.validate_on_timeline(timeline, &second_token, 4, 0),
            Err(ConsentError::Revoked)
        );
    }

    #[test]
    fn destroyed_field_state_weakens_replay_claim_without_upgrading_it() {
        let present = FieldStateV1::Present(CanonicalBytes::from_static(b"value"));
        assert_eq!(
            present.weaken_replay_claim(ErasureReplayClaimV1::Exact),
            ErasureReplayClaimV1::Exact
        );

        let destroyed = FieldStateV1::RedactedDestroyed;
        assert_eq!(
            destroyed.weaken_replay_claim(ErasureReplayClaimV1::Exact),
            ErasureReplayClaimV1::StructuralOnly
        );
        assert_eq!(
            destroyed
                .weaken_replay_claim(ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews),
            ErasureReplayClaimV1::StructuralOnly
        );
        for claim in [
            ErasureReplayClaimV1::StructuralOnly,
            ErasureReplayClaimV1::UnverifiableArtifactsMissing,
            ErasureReplayClaimV1::IncompatibleProfile,
        ] {
            assert_eq!(destroyed.weaken_replay_claim(claim), claim);
        }
    }

    // -- Error display --

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn codec_error_display() {
        assert!(!ConsentCodecError::WrongMagic.to_string().is_empty());
        assert!(!ConsentCodecError::WrongVersion.to_string().is_empty());
        assert!(!ConsentCodecError::WrongArrayLength.to_string().is_empty());
        assert!(!ConsentCodecError::WrongFieldType.to_string().is_empty());
        assert!(!ConsentCodecError::TrailingBytes.to_string().is_empty());
        assert!(!ConsentCodecError::CborError.to_string().is_empty());
        assert!(!ConsentCodecError::UnmatchedRevocation
            .to_string()
            .is_empty());
        assert!(!ConsentCodecError::HistoryTooLong { count: 10_001 }
            .to_string()
            .is_empty());
        assert!(!ConsentCodecError::HistoryCoordinateMismatch
            .to_string()
            .is_empty());
        assert!(!format!("{}", ConsentCodecError::PurposeTooLong { size: 200 }).is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn consent_error_display() {
        assert!(!ConsentError::NoConsent.to_string().is_empty());
        assert!(!ConsentError::Revoked.to_string().is_empty());
        assert!(!ConsentError::Expired.to_string().is_empty());
        assert!(!ConsentError::ModalityNotGranted.to_string().is_empty());
        assert!(!ConsentError::ExportNotPermitted.to_string().is_empty());
        assert!(!ConsentError::ForkNotPermitted.to_string().is_empty());
        assert!(!ConsentError::GeoResolutionNotPermitted
            .to_string()
            .is_empty());
        assert!(!ConsentError::RetentionNotPermitted.to_string().is_empty());
        assert!(!ConsentError::ConsentEventsForbidden.to_string().is_empty());
        assert!(!ConsentError::Quarantined.to_string().is_empty());
        assert!(!ConsentCodecError::Quarantined.to_string().is_empty());
    }
}

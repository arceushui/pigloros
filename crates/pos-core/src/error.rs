use thiserror::Error;

use crate::consent_authority::ConsentAuthorityErrorV1;
use crate::ids::TimelineId;

/// Why an adapter refused a Gateway consent append before it wrote anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum ConsentAppendRefusalV1 {
    #[error("Gateway consent authority is not bound")]
    AuthorityUnbound,
    #[error("Gateway consent append permit is missing")]
    PermitMissing,
    #[error("Gateway consent append permit does not match the bound authority")]
    PermitMismatch,
    #[error("Gateway consent append commit failed and was rolled back")]
    CommitRolledBack,
}

/// Why a database of another store version was refused before anything was written.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum StoreVersionRefusalV1 {
    #[error("the database is newer than this program: its store version is {found}")]
    Newer { found: i64 },
    #[error(
        "the database was not made by this version of the program: its store version is {found}"
    )]
    NotThisVersion { found: i64 },
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("timeline not found: {0}")]
    TimelineNotFound(TimelineId),

    #[error("admitted Fork cannot be deleted: {0}")]
    AdmittedForkNotDeletable(TimelineId),

    #[error("seq out of range: requested {requested}, head is {head}")]
    SeqOutOfRange { requested: u64, head: u64 },

    #[error("fork point seq {fork_seq} is beyond timeline head {head}")]
    ForkBeyondHead { fork_seq: u64, head: u64 },

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("monotonic ULID generator overflow")]
    IdGenerationOverflow,

    #[error("canonical CBOR numeric conversion failed")]
    CanonicalCborNumericConversion,

    #[error("canonical CBOR serialization error: {0}")]
    CanonicalCborSerialization(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("storage outcome is unknown: {0}")]
    StorageOutcomeUnknown(String),

    #[error("artifact is unavailable for authoritative use")]
    ArtifactUnavailable,

    #[error("payload too large: {size} bytes")]
    PayloadTooLarge { size: usize },

    #[error("event metadata field {field} too large: {size} bytes")]
    EventMetadataTooLarge { field: &'static str, size: usize },

    #[error("bounded event read exceeds aggregate byte limit: {size} bytes")]
    ReadBytesTooLarge { size: usize },

    #[error("bounded event read exceeds elapsed-time limit: {elapsed_micros} microseconds")]
    ReadTimeTooLarge { elapsed_micros: u64 },

    #[error("fork depth too large: {depth}")]
    ForkDepthTooLarge { depth: usize },

    #[error("signature verification failed")]
    SignatureVerificationFailed,

    #[error("hash chain broken at seq {seq}")]
    HashChainBroken { seq: u64 },

    #[error("geographic admission validation failed")]
    GeographicAdmissionValidationFailed,

    #[error("geographic admission authentication failed")]
    GeographicAdmissionAuthenticationFailed,

    #[error("geographic admission unavailable")]
    GeographicAdmissionUnavailable,

    #[error("geographic admission outcome unknown")]
    GeographicAdmissionOutcomeUnknown,

    #[error("erasure access is frozen at the Tick Boundary")]
    ErasureAccessFrozen,

    #[error("erasure containment boundary is unavailable")]
    ErasureContainmentUnavailable,

    /// The writer's attached Gateway mode-binding epoch is not the store's
    /// persisted epoch, or an unattached writer met a bound store (ADR-134
    /// §8). Nothing was committed.
    #[error("gateway mode binding is stale")]
    ModeBindingStale,

    #[error("plaintext Persona Preferences are unavailable for this subject")]
    SubjectPlaintextPreferenceRefused,

    /// The adapter refused a Gateway consent append before writing anything.
    #[error(transparent)]
    ConsentAppendRefused(#[from] ConsentAppendRefusalV1),

    /// The consent authority's lease fence refused the write. Nothing was committed.
    #[error(transparent)]
    ConsentAuthority(#[from] ConsentAuthorityErrorV1),

    /// The protected store was held by another participant, so the call was
    /// refused before its operation began. Nothing was read or written.
    #[error("protected store busy")]
    StoreBusy,

    /// The database has another store version. Nothing was written.
    #[error(transparent)]
    StoreVersion(#[from] StoreVersionRefusalV1),
}

impl CoreError {
    /// The refusal of a database of another store version, if this error is one.
    #[must_use]
    pub fn into_store_version(self) -> Option<StoreVersionRefusalV1> {
        match self {
            Self::StoreVersion(refusal) => Some(refusal),
            _ => None,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::ids::TimelineId;

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_consent_authority_refusal_keeps_its_text() {
        let e = CoreError::from(ConsentAuthorityErrorV1::LeaseFenced);
        assert_eq!(e.to_string(), "consent authority lease fenced");
        assert!(matches!(
            e,
            CoreError::ConsentAuthority(ConsentAuthorityErrorV1::LeaseFenced)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn only_a_store_version_error_gives_its_refusal() {
        let refusal = StoreVersionRefusalV1::Newer { found: 2 };
        assert_eq!(CoreError::from(refusal).into_store_version(), Some(refusal));
        assert_eq!(CoreError::StoreBusy.into_store_version(), None);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_busy_store_refusal_keeps_its_text() {
        assert_eq!(CoreError::StoreBusy.to_string(), "protected store busy");
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_consent_append_refusal_keeps_its_text() {
        for (refusal, text) in [
            (
                ConsentAppendRefusalV1::AuthorityUnbound,
                "Gateway consent authority is not bound",
            ),
            (
                ConsentAppendRefusalV1::PermitMissing,
                "Gateway consent append permit is missing",
            ),
            (
                ConsentAppendRefusalV1::PermitMismatch,
                "Gateway consent append permit does not match the bound authority",
            ),
            (
                ConsentAppendRefusalV1::CommitRolledBack,
                "Gateway consent append commit failed and was rolled back",
            ),
        ] {
            assert_eq!(CoreError::from(refusal).to_string(), text);
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn timeline_not_found_displays() {
        let id = TimelineId::new();
        let e = CoreError::TimelineNotFound(id);
        assert!(e.to_string().contains("timeline not found"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn admitted_fork_not_deletable_displays() {
        let id = TimelineId::new();
        let e = CoreError::AdmittedForkNotDeletable(id);
        let expected = format!("admitted Fork cannot be deleted: {id}");
        assert_eq!(e.to_string(), expected);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn seq_out_of_range_displays() {
        let e = CoreError::SeqOutOfRange {
            requested: 100,
            head: 50,
        };
        assert!(e.to_string().contains("100"));
        assert!(e.to_string().contains("50"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fork_beyond_head_displays() {
        let e = CoreError::ForkBeyondHead {
            fork_seq: 99,
            head: 10,
        };
        assert!(e.to_string().contains("99"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn storage_error_displays() {
        let e = CoreError::Storage("disk full".to_owned());
        assert!(e.to_string().contains("disk full"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bounded_read_byte_error_displays() {
        let e = CoreError::ReadBytesTooLarge { size: 10 };
        assert!(e.to_string().contains("10"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bounded_read_time_error_displays() {
        let e = CoreError::ReadTimeTooLarge { elapsed_micros: 10 };
        assert!(e.to_string().contains("10"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn serialization_error_displays() {
        let e = CoreError::Serialization("bad cbor".to_owned());
        assert!(e.to_string().contains("bad cbor"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn id_generation_overflow_displays() {
        assert!(CoreError::IdGenerationOverflow.to_string().contains("ULID"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn canonical_cbor_errors_display() {
        assert!(CoreError::CanonicalCborNumericConversion
            .to_string()
            .contains("numeric"));
        assert!(
            CoreError::CanonicalCborSerialization("writer failed".to_owned())
                .to_string()
                .contains("writer failed")
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn payload_too_large_displays() {
        let e = CoreError::PayloadTooLarge { size: 1024 };
        assert!(e.to_string().contains("1024"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn event_metadata_too_large_displays() {
        let e = CoreError::EventMetadataTooLarge {
            field: "event_type",
            size: 1024,
        };
        assert!(e.to_string().contains("event_type"));
        assert!(e.to_string().contains("1024"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fork_depth_too_large_displays() {
        let e = CoreError::ForkDepthTooLarge { depth: 65 };
        assert!(e.to_string().contains("65"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn signature_verification_failed_displays() {
        let e = CoreError::SignatureVerificationFailed;
        assert!(e.to_string().contains("verification failed"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn hash_chain_broken_displays() {
        let e = CoreError::HashChainBroken { seq: 7 };
        assert!(e.to_string().contains('7'));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn erasure_containment_errors_display() {
        assert!(CoreError::ErasureAccessFrozen
            .to_string()
            .contains("erasure access"));
        assert!(CoreError::ErasureContainmentUnavailable
            .to_string()
            .contains("containment"));
        assert!(CoreError::ModeBindingStale
            .to_string()
            .contains("mode binding is stale"));
    }
}

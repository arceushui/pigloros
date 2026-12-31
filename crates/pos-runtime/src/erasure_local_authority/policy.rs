use pos_core::{
    ArtifactDataClassV1, ErasureArtifactClassV1, ErasureInventoryCategoryV1, ErasureReferenceV1,
    LocalErasureClassificationV1, LocalErasurePolicyV1,
};

use ArtifactDataClassV1::{ConsentedSharedData as Consented, PrivateSubjectData as Private};
use ErasureArtifactClassV1::{
    CalibrationReport, CausalTrace, ConformanceReport, Export, ForkOrSnapshot, ReproManifest,
    TimelineReplay,
};
use ErasureInventoryCategoryV1::{Artifact, Backup, Key, Replica};

pub const LOCAL_ERASURE_AUTO_RETRY_MAX_V1: u64 = 3;

pub const LOCAL_ERASURE_QUOTA_ATTEMPTS_V1: u64 = 64;

pub const LOCAL_ERASURE_STORE_REQUEST_RESERVE_V1: u64 = 512;

// Compile-time guarantee that per-subject lifetime quota floor((max_requests - reserve) / 32) >= 1.
const _: () = assert!(
    (pos_core::ERASURE_MAX_INVENTORY_REQUESTS as u64 - LOCAL_ERASURE_STORE_REQUEST_RESERVE_V1)
        / pos_core::MAX_AUTHORITY_SCOPE_MEMBERS as u64
        >= 1
);

pub const LOCAL_ERASURE_MAX_REPREPARE_V1: u64 = 3;

pub type LocalErasureClassificationRowV1 = (
    ErasureArtifactClassV1,
    ArtifactDataClassV1,
    ErasureInventoryCategoryV1,
    &'static str,
);

const ARD1_ROWS: usize = 7 * 2 * 3;

const SOURCE_ROWS: usize = 8;

pub const LOCAL_ERASURE_CLASSIFICATION_COUNT_V1: usize = ARD1_ROWS + SOURCE_ROWS;

const _: () = assert!(LOCAL_ERASURE_CLASSIFICATION_COUNT_V1 <= 256);

pub const LOCAL_ERASURE_CLASSIFICATION_V1: [LocalErasureClassificationRowV1;
    LOCAL_ERASURE_CLASSIFICATION_COUNT_V1] = [
    (TimelineReplay, Private, Artifact, "artifact-store"),
    (TimelineReplay, Private, Artifact, "client-cache-signal"),
    (TimelineReplay, Private, Artifact, "host-record"),
    (TimelineReplay, Private, Artifact, "timeline-payload"),
    (TimelineReplay, Private, Key, "key-registry"),
    (TimelineReplay, Private, Replica, "local-replica"),
    (TimelineReplay, Private, Backup, "local-backup-inventory"),
    (TimelineReplay, Consented, Artifact, "artifact-store"),
    (TimelineReplay, Consented, Artifact, "client-cache-signal"),
    (TimelineReplay, Consented, Key, "key-registry"),
    (TimelineReplay, Consented, Replica, "local-replica"),
    (TimelineReplay, Consented, Backup, "local-backup-inventory"),
    (ReproManifest, Private, Artifact, "artifact-store"),
    (ReproManifest, Private, Key, "key-registry"),
    (ReproManifest, Private, Backup, "local-backup-inventory"),
    (ReproManifest, Consented, Artifact, "artifact-store"),
    (ReproManifest, Consented, Key, "key-registry"),
    (ReproManifest, Consented, Backup, "local-backup-inventory"),
    (CausalTrace, Private, Artifact, "artifact-store"),
    (CausalTrace, Private, Key, "key-registry"),
    (CausalTrace, Private, Backup, "local-backup-inventory"),
    (CausalTrace, Consented, Artifact, "artifact-store"),
    (CausalTrace, Consented, Key, "key-registry"),
    (CausalTrace, Consented, Backup, "local-backup-inventory"),
    (CalibrationReport, Private, Artifact, "managed-report"),
    (CalibrationReport, Private, Key, "key-registry"),
    (CalibrationReport, Private, Backup, "local-backup-inventory"),
    (CalibrationReport, Consented, Artifact, "managed-report"),
    (CalibrationReport, Consented, Key, "key-registry"),
    (
        CalibrationReport,
        Consented,
        Backup,
        "local-backup-inventory",
    ),
    (Export, Private, Artifact, "artifact-store"),
    (Export, Private, Artifact, "gateway-revision"),
    (Export, Private, Key, "key-registry"),
    (Export, Private, Backup, "local-backup-inventory"),
    (Export, Consented, Artifact, "artifact-store"),
    (Export, Consented, Artifact, "export-recipient"),
    (Export, Consented, Key, "key-registry"),
    (Export, Consented, Backup, "local-backup-inventory"),
    (ForkOrSnapshot, Private, Artifact, "artifact-store"),
    (ForkOrSnapshot, Private, Key, "key-registry"),
    (ForkOrSnapshot, Private, Backup, "local-backup-inventory"),
    (ForkOrSnapshot, Consented, Artifact, "artifact-store"),
    (ForkOrSnapshot, Consented, Key, "key-registry"),
    (ForkOrSnapshot, Consented, Backup, "local-backup-inventory"),
    (ConformanceReport, Private, Artifact, "managed-report"),
    (ConformanceReport, Private, Key, "key-registry"),
    (ConformanceReport, Private, Backup, "local-backup-inventory"),
    (ConformanceReport, Consented, Artifact, "managed-report"),
    (ConformanceReport, Consented, Key, "key-registry"),
    (
        ConformanceReport,
        Consented,
        Backup,
        "local-backup-inventory",
    ),
];

pub const LOCAL_ERASURE_POLICY_REFERENCE_V1: ErasureReferenceV1 =
    ErasureReferenceV1::from_digest(POLICY_DIGEST);

const POLICY_DIGEST: [u8; 32] = [
    0xfe, 0x93, 0xf3, 0x19, 0x01, 0xca, 0x70, 0x38, 0xc8, 0x93, 0x9d, 0xb1, 0x5b, 0xdc, 0x6f, 0xa5,
    0x2c, 0x26, 0x2c, 0x11, 0x0e, 0xc8, 0xb6, 0x4f, 0x2e, 0xc5, 0xd8, 0xcf, 0xb1, 0x7a, 0x19, 0x7e,
];

#[must_use]
pub fn compiled_local_erasure_policy_v1() -> LocalErasurePolicyV1 {
    LocalErasurePolicyV1 {
        retained_classes: vec![
            ArtifactDataClassV1::PublicRecord,
            ArtifactDataClassV1::AggregateData,
            ArtifactDataClassV1::StructuralAuditMetadata,
        ],
        classification: LOCAL_ERASURE_CLASSIFICATION_V1
            .iter()
            .map(|&(artifact_class, data_class, category, ack_class)| {
                LocalErasureClassificationV1 {
                    artifact_class: u64::from(artifact_class),
                    data_class,
                    category: u64::from(category),
                    ack_class: ack_class.to_owned(),
                }
            })
            .collect(),
        auto_retry_max: LOCAL_ERASURE_AUTO_RETRY_MAX_V1,
        quota_attempts: LOCAL_ERASURE_QUOTA_ATTEMPTS_V1,
        store_request_reserve: LOCAL_ERASURE_STORE_REQUEST_RESERVE_V1,
        max_reprepare: LOCAL_ERASURE_MAX_REPREPARE_V1,
    }
}

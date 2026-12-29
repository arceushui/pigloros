//! Operator-owned, durable TPS1 admission for the Gateway EPF1 boundary.
//!
//! The release anchor is supplied by the trusted host, never read from TPS1.
//! This registry authenticates policy state; it does not install an EPF1 or
//! grant a runtime Plugin pin by itself.

use pos_conformance::{
    DeploymentScopeV1, DeploymentTupleV1, ExecutionProfileRowV1, ExecutionProfileV1,
    TrustPolicyRootV1, TrustPolicySnapshotV1,
};
use rusqlite::{params, Connection, ErrorCode, OpenFlags, TransactionBehavior};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// How a deployment decides that its host clock may prove TPS1 validity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeploymentClockV1 {
    /// Compare the host clock with the TPS1 expiry only.
    Local,
    /// The host has no network time. The clock must also be at or after the
    /// UTC high-water mark in the trust state store, and the expiry check
    /// adds the dossier's maximum drift margin.
    AirGapped { drift_margin_seconds: u64 },
}

impl DeploymentClockV1 {
    /// The deployment scope this rule belongs to.
    #[must_use]
    pub const fn scope(self) -> DeploymentScopeV1 {
        match self {
            Self::Local => DeploymentScopeV1::Local,
            Self::AirGapped { .. } => DeploymentScopeV1::AirGapped,
        }
    }

    /// Check the clock against the expiry and the stored mark, and return the
    /// mark a successful admission stores, if this rule keeps one.
    const fn check(
        self,
        now: u64,
        expiry: u64,
        utc_high_water: u64,
    ) -> Result<Option<u64>, TrustPolicyRegistryErrorV1> {
        let (drift_margin_seconds, mark) = match self {
            Self::Local => (0, None),
            Self::AirGapped {
                drift_margin_seconds,
            } => (drift_margin_seconds, Some(now)),
        };
        if now.saturating_add(drift_margin_seconds) > expiry {
            Err(TrustPolicyRegistryErrorV1::Expired)
        } else if mark.is_some() && now < utc_high_water {
            Err(TrustPolicyRegistryErrorV1::TrustedTimeRegressed)
        } else {
            Ok(mark)
        }
    }
}

/// Operator-approved identity pinned outside the incoming TPS1 record.
pub struct OperatorReleaseTrustV1 {
    policy_id: String,
    operator_public_key: [u8; 32],
    genesis_digest: [u8; 32],
    clock: DeploymentClockV1,
}

impl OperatorReleaseTrustV1 {
    /// Construct release inputs; the trusted Gateway host must pin these to
    /// its independently approved release, not accept them from a caller.
    #[must_use]
    pub const fn new(
        policy_id: String,
        operator_public_key: [u8; 32],
        genesis_digest: [u8; 32],
        clock: DeploymentClockV1,
    ) -> Self {
        Self {
            policy_id,
            operator_public_key,
            genesis_digest,
            clock,
        }
    }

    /// Select the anchor of one deployment from the release table by profile
    /// ID and the scope of `clock`.
    ///
    /// `None` means the key is not a table row, the table does not hold
    /// exactly one such tuple, or the scope does not have one anchor of its
    /// own.
    #[must_use]
    pub fn select(
        tuples: &[DeploymentTupleV1<'_>],
        profile_id: &str,
        clock: DeploymentClockV1,
    ) -> Option<Self> {
        let scope = clock.scope();
        let row = ExecutionProfileRowV1::from_key(profile_id, scope)?;
        let mut matching = tuples.iter().filter(|tuple| {
            ExecutionProfileRowV1::from_key(tuple.profile_id, tuple.scope) == Some(row)
        });
        let anchor = matching.next()?.anchor;
        let own_anchor = tuples
            .iter()
            .all(|tuple| (tuple.scope == scope) == (tuple.anchor == anchor));
        (matching.next().is_none() && own_anchor).then(|| Self {
            policy_id: anchor.policy_id.to_owned(),
            operator_public_key: anchor.operator_key,
            genesis_digest: anchor.genesis_tps1_digest,
            clock,
        })
    }

    /// The operator's Ed25519 public key this release pins: the key
    /// retained TPS1 evidence must verify under (ADR-136 Q17).
    #[must_use]
    pub const fn operator_public_key(&self) -> [u8; 32] {
        self.operator_public_key
    }
}

/// Host-owned request for one exact canonical EPF1 artifact.
///
/// The signing key id and root version are claims about the artifact; this
/// registry checks them against current TPS1 policy but does not verify the
/// EPF1 signature. See [`AdmittedTrustSnapshotV1::signing_root`].
#[derive(Clone, Copy)]
pub struct GatewayEpf1TrustRequestV1<'a> {
    pub exact_epf1: &'a [u8],
    pub signing_key_id: &'a str,
    pub signing_root_version: u64,
}

/// Authenticated snapshot evidence, not a production installation capability.
pub struct AdmittedTrustSnapshotV1 {
    digest: [u8; 32],
    epoch: u64,
    raw_epf1_digest: [u8; 32],
    signing_root: TrustPolicyRootV1,
}

impl AdmittedTrustSnapshotV1 {
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub const fn raw_epf1_digest(&self) -> [u8; 32] {
        self.raw_epf1_digest
    }

    /// The current, unrevoked TPS1 root matching the request's claimed
    /// signing key. The registration operation must verify the EPF1
    /// signature against this root's public key before installing anything.
    #[must_use]
    pub const fn signing_root(&self) -> &TrustPolicyRootV1 {
        &self.signing_root
    }
}

/// The authenticated current TPS1 of one deployment trust state store.
///
/// It is read evidence for a consumer that verifies records against the
/// installed policy, such as the ADR-136 Local erasure bundle; it admits
/// nothing by itself.
pub struct CurrentTrustPolicyV1 {
    bytes: Vec<u8>,
    digest: [u8; 32],
    snapshot: TrustPolicySnapshotV1,
    expiry: u64,
}

impl CurrentTrustPolicyV1 {
    /// The exact canonical TPS1 bytes the store holds.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The BLAKE3 digest of [`Self::bytes`], the digest TPS1 successors
    /// chain through `previous_snapshot_digest`.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The decoded snapshot, authenticated against the release anchor.
    #[must_use]
    pub const fn snapshot(&self) -> &TrustPolicySnapshotV1 {
        &self.snapshot
    }

    /// `offline_valid_through` as Unix seconds (UTC).
    #[must_use]
    pub const fn expiry(&self) -> u64 {
        self.expiry
    }
}

/// Whether the current TPS1 permits one EPF1 and its claimed signing root: the
/// raw digest and that root, or why not. The EPF1 signature is not verified.
pub type Epf1TrustVerdictV1 = Result<([u8; 32], TrustPolicyRootV1), TrustPolicyRegistryErrorV1>;

/// Safe, closed TPS1 deployment admission errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TrustPolicyRegistryErrorV1 {
    #[error("invalid deployment TPS1 snapshot")]
    InvalidSnapshot,
    #[error("TPS1 operator signature is not trusted")]
    InvalidOperatorSignature,
    #[error("TPS1 genesis does not match the operator release")]
    InvalidGenesis,
    #[error("deployment trust state is not provisioned")]
    MissingState,
    #[error("deployment trust state is already provisioned")]
    AlreadyProvisioned,
    /// A journal of a store that is no longer there is beside the new path.
    #[error("a leftover -wal or -journal file of an earlier deployment trust state store exists")]
    LeftoverJournal,
    #[error("deployment trust state is corrupt")]
    CorruptState,
    #[error("TPS1 epoch or predecessor is stale")]
    StaleSnapshot,
    #[error("global Gateway requires TPS1 position zero")]
    UnsupportedPosition,
    #[error("TPS1 offline validity has expired or is invalid")]
    Expired,
    /// The host clock is before the stored UTC high-water mark.
    #[error("host clock is before the UTC high-water mark")]
    TrustedTimeRegressed,
    /// The host clock is before the Unix epoch.
    #[error("host clock cannot provide a UTC time")]
    TrustedTimeUnavailable,
    #[error("EPF1 artifact or signing root is revoked")]
    Revoked,
    #[error("EPF1 signing root is not current")]
    UnsupportedRoot,
    #[error("EPF1 version is below the TPS1 minimum")]
    UnsupportedVersion,
    #[error("EPF1 exact canonical artifact is invalid")]
    InvalidEpf1,
    #[error("deployment trust storage is unavailable")]
    StorageUnavailable,
}

struct StoredSnapshot {
    snapshot: TrustPolicySnapshotV1,
    bytes: Vec<u8>,
    digest: [u8; 32],
    genesis_digest: [u8; 32],
    utc_high_water: u64,
}

/// An incoming TPS1 that passed every check needing no stored state.
struct IncomingPolicy {
    snapshot: TrustPolicySnapshotV1,
    digest: [u8; 32],
    expiry: u64,
}

/// What applying a TPS1 did inside a transaction still to be committed.
struct AppliedPolicy {
    changed: bool,
    mark: Option<u64>,
}

/// One private `SQLite` WAL state store owned by the Gateway host.
///
/// A whole-store rollback while the host is stopped is outside the protection
/// of this first deployment. A serving Gateway owns one instance and holds its
/// mutable borrow through registration mutation; an operator command opens its
/// own, and the store's write transactions serialize the two.
pub struct DeploymentTrustPolicyRegistryV1 {
    connection: Connection,
    release: OperatorReleaseTrustV1,
    path: PathBuf,
    state_identity: (u64, u64),
}

impl DeploymentTrustPolicyRegistryV1 {
    /// Create the first trust state store from the genesis TPS1 the release
    /// anchor pins. Gateway startup never calls it.
    ///
    /// The release's [`DeploymentClockV1`] checks the expiry first, as for a
    /// successor, and an Air-Gapped store starts with the current time as its
    /// UTC high-water mark. The state file has owner-only permissions and
    /// appears at `path` only when it is complete.
    ///
    /// # Errors
    /// Rejects a non-genesis or incorrectly signed record, wrong release
    /// anchor, nonzero global position, an unreadable or passed expiry, a
    /// clock before the Unix epoch, an existing entry at `path` or a leftover
    /// `SQLite` journal beside it, and a failed write. The existing entry and
    /// the journal are refused before the expiry is checked. A refusal or failure
    /// leaves no store and changes no existing file. The one exception is a
    /// failed sync of the directory after the complete store is in place,
    /// which is reported as unavailable storage.
    pub fn provision_explicit(
        path: &Path,
        release: &OperatorReleaseTrustV1,
        exact_tps1: &[u8],
    ) -> Result<(), TrustPolicyRegistryErrorV1> {
        utc_seconds(SystemTime::now())
            .and_then(|now| Self::provision_at(path, release, exact_tps1, now))
    }

    fn provision_at(
        path: &Path,
        release: &OperatorReleaseTrustV1,
        exact_tps1: &[u8],
        now: u64,
    ) -> Result<(), TrustPolicyRegistryErrorV1> {
        let snapshot = authenticate(exact_tps1, release)?;
        let digest = raw_digest(exact_tps1);
        if snapshot.epoch != 1
            || snapshot.previous_snapshot_digest.is_some()
            || digest != release.genesis_digest
        {
            return Err(TrustPolicyRegistryErrorV1::InvalidGenesis);
        }
        // An existing store is reported as such, whatever the new TPS1's expiry.
        require_global_position(&snapshot).and_then(|()| refuse_existing_state(path))?;
        let expiry = readable_expiry(&snapshot)?;
        // A new store has no mark to compare; it keeps the one a successful
        // advance would store now.
        let mark = release.clock.check(now, expiry, 0)?.unwrap_or_default();
        publish_new_state(path, |staged| {
            write_genesis(staged, release, exact_tps1, &digest, mark)
        })
    }

    /// Explicit operator recovery after the host clock was set back past the
    /// UTC high-water mark. The Gateway never calls it.
    ///
    /// The mark is set to the current host clock and an audit record is
    /// written in the same transaction; the TPS1 state does not change.
    ///
    /// # Errors
    /// Fails closed when the state is missing, corrupt or not authenticated by
    /// `release`, when the clock is before the Unix epoch, or when the
    /// transaction fails.
    pub fn reset_clock_explicit(
        path: &Path,
        release: OperatorReleaseTrustV1,
    ) -> Result<(), TrustPolicyRegistryErrorV1> {
        utc_seconds(SystemTime::now()).and_then(|now| Self::reset_clock_at(path, release, now))
    }

    fn reset_clock_at(
        path: &Path,
        release: OperatorReleaseTrustV1,
        now: u64,
    ) -> Result<(), TrustPolicyRegistryErrorV1> {
        let mut registry = Self::open_current(path, release)?;
        let release = &registry.release;
        registry
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_unavailable)
            .and_then(|transaction| {
                read_trusted_state(&transaction, release).and_then(|_| {
                    store_mark(&transaction, now)
                        .and_then(|()| audit_current(&transaction, "operator-clock-reset"))
                        .and_then(|()| transaction.commit())
                        .map_err(storage_unavailable)
                })
            })
            .and_then(|()| registry.ensure_path_identity())
    }

    /// Open only an existing, intact and authenticated operator state store.
    ///
    /// # Errors
    /// Missing or corrupt state fails closed; startup never provisions it.
    pub fn open_current(
        path: &Path,
        release: OperatorReleaseTrustV1,
    ) -> Result<Self, TrustPolicyRegistryErrorV1> {
        let state_identity = path_identity(path)?;
        let connection = open_connection(path)?;
        read_trusted_state(&connection, &release)?;
        // The validated connection must still belong to the file whose
        // identity later admissions compare against.
        path_identity(path)
            .ok()
            .filter(|identity| *identity == state_identity)
            .map(|_| Self {
                connection,
                release,
                path: path.to_owned(),
                state_identity,
            })
            .ok_or(TrustPolicyRegistryErrorV1::CorruptState)
    }

    /// Read the current TPS1 and re-authenticate it against the release
    /// anchor through the same checks as every admission.
    ///
    /// # Errors
    /// Fails closed when the state file was replaced, is corrupt, no longer
    /// authenticates against the release anchor, or holds an expiry that is
    /// not a valid UTC time.
    pub fn current_trust_policy(&self) -> Result<CurrentTrustPolicyV1, TrustPolicyRegistryErrorV1> {
        self.read_current().map(|(current, _)| current)
    }

    /// Check each EPF1 of `requests` against the current TPS1 at `now`,
    /// without changing the store.
    ///
    /// One read of the store serves the whole call, so the returned policy and
    /// every verdict, in request order, belong to the same TPS1 even while an
    /// operator command installs a successor. The checks are those of
    /// [`Self::with_admitted_epf1`], but the Air-Gapped high-water mark is only
    /// compared, never advanced.
    ///
    /// # Errors
    /// Fails as [`Self::current_trust_policy`] does, when `now` is before the
    /// Unix epoch, and when the release's [`DeploymentClockV1`] refuses `now`.
    /// A refusal of one EPF1 is its own verdict and leaves the others
    /// unaffected.
    pub fn verify_current_epf1s(
        &self,
        requests: &[GatewayEpf1TrustRequestV1<'_>],
        now: SystemTime,
    ) -> Result<(CurrentTrustPolicyV1, Vec<Epf1TrustVerdictV1>), TrustPolicyRegistryErrorV1> {
        let now = utc_seconds(now)?;
        let (current, utc_high_water) = self.read_current()?;
        self.release
            .clock
            .check(now, current.expiry, utc_high_water)
            .map(|_| {
                let verdicts = requests
                    .iter()
                    .map(|request| verify_epf1(&current.snapshot, request))
                    .collect();
                (current, verdicts)
            })
    }

    /// The current TPS1 that permits `request` at `now`, with the epoch of the
    /// policy it succeeds, or `None` for the first one.
    ///
    /// One read transaction serves both, so they belong together even while an
    /// operator command installs a successor. The checks are those of
    /// [`Self::verify_current_epf1s`]; the predecessor is found by the digest
    /// the current policy names, and its epoch is at least 1 and below the
    /// current one.
    ///
    /// # Errors
    /// Fails as [`Self::verify_current_epf1s`] does, with the refusal of the
    /// EPF1, or when no audit record holds the named predecessor at such an
    /// epoch.
    pub fn verify_current_epf1_with_previous_epoch(
        &self,
        request: GatewayEpf1TrustRequestV1<'_>,
        now: SystemTime,
    ) -> Result<(CurrentTrustPolicyV1, Option<u64>), TrustPolicyRegistryErrorV1> {
        self.connection
            .unchecked_transaction()
            .map_err(storage_unavailable)
            .and_then(|_read| {
                self.verify_current_epf1s(&[request], now)
                    .and_then(|(current, verdicts)| {
                        verdicts
                            .into_iter()
                            .collect::<Result<Vec<_>, _>>()
                            .and_then(|_| previous_epoch(&self.connection, &current.snapshot))
                            .map(|epoch| (current, epoch))
                    })
            })
    }

    /// The current TPS1 and the UTC high-water mark stored with it.
    fn read_current(&self) -> Result<(CurrentTrustPolicyV1, u64), TrustPolicyRegistryErrorV1> {
        self.ensure_path_identity()
            .and_then(|()| read_trusted_state(&self.connection, &self.release))
            .and_then(|stored| {
                parse_utc_seconds(&stored.snapshot.offline_valid_through)
                    .ok_or(TrustPolicyRegistryErrorV1::CorruptState)
                    .map(|expiry| {
                        let current = CurrentTrustPolicyV1 {
                            bytes: stored.bytes,
                            digest: stored.digest,
                            snapshot: stored.snapshot,
                            expiry,
                        };
                        (current, stored.utc_high_water)
                    })
            })
    }

    /// Authenticate current TPS1 and one raw EPF1 before calling the trusted
    /// registration operation while this registry remains mutably borrowed.
    ///
    /// The clock and expiry checks of the release's [`DeploymentClockV1`] run
    /// first, and their denial changes no state. A signed successor that
    /// passes them is durably committed even when this EPF1 is then denied,
    /// so a revocation cannot be lost on a denied request. A successor whose
    /// expiry cannot be read is rejected without changing state.
    ///
    /// Only a successful Air-Gapped admission advances the UTC high-water
    /// mark, in the transaction that commits the TPS1 state. That happens
    /// before the callback runs, so the mark stays advanced if it fails.
    ///
    /// The callback receives evidence only after that check succeeds.
    /// The callback must perform registry mutation synchronously and must not
    /// hand this evidence to a caller as a production capability.
    ///
    /// # Errors
    /// Rejects missing, stale, forged, expired or revoked policy and EPF1, and
    /// an Air-Gapped clock before the high-water mark.
    pub fn with_admitted_epf1<T>(
        &mut self,
        exact_tps1: &[u8],
        request: GatewayEpf1TrustRequestV1<'_>,
        register: impl FnOnce(&AdmittedTrustSnapshotV1) -> Result<T, TrustPolicyRegistryErrorV1>,
    ) -> Result<T, TrustPolicyRegistryErrorV1> {
        utc_seconds(SystemTime::now())
            .and_then(|now| self.with_admitted_epf1_at(exact_tps1, request, now, register))
    }

    fn with_admitted_epf1_at<T>(
        &mut self,
        exact_tps1: &[u8],
        request: GatewayEpf1TrustRequestV1<'_>,
        now: u64,
        register: impl FnOnce(&AdmittedTrustSnapshotV1) -> Result<T, TrustPolicyRegistryErrorV1>,
    ) -> Result<T, TrustPolicyRegistryErrorV1> {
        self.admit_at(exact_tps1, request, now)
            .and_then(|evidence| register(&evidence))
    }

    /// Check the clock, advance policy, then check one EPF1; only the
    /// generic registration wrapper may expose the resulting evidence.
    fn admit_at(
        &mut self,
        exact_tps1: &[u8],
        request: GatewayEpf1TrustRequestV1<'_>,
        now: u64,
    ) -> Result<AdmittedTrustSnapshotV1, TrustPolicyRegistryErrorV1> {
        let incoming = self.check_incoming(exact_tps1)?;
        let release = &self.release;
        self.connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_unavailable)
            .and_then(|transaction| {
                let applied = apply_policy(&transaction, release, exact_tps1, &incoming, now)?;
                let verdict = verify_epf1(&incoming.snapshot, &request);
                if let Some(mark) = applied.mark.filter(|_| verdict.is_ok()) {
                    store_mark(&transaction, mark).map_err(storage_unavailable)?;
                }
                transaction
                    .commit()
                    .map_err(storage_unavailable)
                    .map(|()| verdict)
            })
            .and_then(|verdict| self.ensure_path_identity().and(verdict))
            .map(|(raw_epf1_digest, signing_root)| AdmittedTrustSnapshotV1 {
                digest: incoming.digest,
                epoch: incoming.snapshot.epoch,
                raw_epf1_digest,
                signing_root,
            })
    }

    /// Explicit operator advance to one signed successor TPS1, serialized
    /// with a running Gateway by the store's write transaction.
    ///
    /// It applies the same checks as an admission, without an EPF1, and
    /// returns the installed epoch. Resubmitting the current TPS1 changes
    /// only the Air-Gapped high-water mark. Every success leaves an audit
    /// record.
    ///
    /// # Errors
    /// Rejects a stale, forged or expired TPS1, a clock before the high-water
    /// mark, and corrupt or replaced state. A rejected TPS1 changes no state.
    /// [`TrustPolicyRegistryErrorV1::CorruptState`] and
    /// [`TrustPolicyRegistryErrorV1::MissingState`] can also mean that the
    /// state file was replaced or removed after the commit, so the caller must
    /// not treat them as proof that nothing was stored.
    pub fn advance_explicit(
        &mut self,
        exact_tps1: &[u8],
    ) -> Result<u64, TrustPolicyRegistryErrorV1> {
        utc_seconds(SystemTime::now()).and_then(|now| self.advance_at(exact_tps1, now))
    }

    fn advance_at(
        &mut self,
        exact_tps1: &[u8],
        now: u64,
    ) -> Result<u64, TrustPolicyRegistryErrorV1> {
        let incoming = self.check_incoming(exact_tps1)?;
        let release = &self.release;
        self.connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_unavailable)
            .and_then(|transaction| {
                let applied = apply_policy(&transaction, release, exact_tps1, &incoming, now)?;
                if !applied.changed {
                    audit_current(&transaction, "operator-resubmit")
                        .map_err(storage_unavailable)?;
                }
                if let Some(mark) = applied.mark {
                    store_mark(&transaction, mark).map_err(storage_unavailable)?;
                }
                transaction.commit().map_err(storage_unavailable)
            })
            .and_then(|()| self.ensure_path_identity())
            .map(|()| incoming.snapshot.epoch)
    }

    fn check_incoming(
        &self,
        exact_tps1: &[u8],
    ) -> Result<IncomingPolicy, TrustPolicyRegistryErrorV1> {
        self.ensure_path_identity()?;
        let snapshot = authenticate(exact_tps1, &self.release)?;
        require_global_position(&snapshot)?;
        readable_expiry(&snapshot).map(|expiry| IncomingPolicy {
            snapshot,
            digest: raw_digest(exact_tps1),
            expiry,
        })
    }

    fn ensure_path_identity(&self) -> Result<(), TrustPolicyRegistryErrorV1> {
        if path_identity(&self.path)? == self.state_identity {
            Ok(())
        } else {
            Err(TrustPolicyRegistryErrorV1::CorruptState)
        }
    }
}

fn path_identity(path: &Path) -> Result<(u64, u64), TrustPolicyRegistryErrorV1> {
    std::fs::metadata(path)
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .map_err(|_| TrustPolicyRegistryErrorV1::MissingState)
}

/// Check the clock against the stored state, then advance it to `incoming`
/// inside the caller's transaction. The caller stores the returned mark.
fn apply_policy(
    connection: &Connection,
    release: &OperatorReleaseTrustV1,
    exact_tps1: &[u8],
    incoming: &IncomingPolicy,
    now: u64,
) -> Result<AppliedPolicy, TrustPolicyRegistryErrorV1> {
    let stored = read_trusted_state(connection, release)?;
    let mark = release
        .clock
        .check(now, incoming.expiry, stored.utc_high_water)?;
    advance_state(connection, &stored, exact_tps1, incoming)
        .map(|changed| AppliedPolicy { changed, mark })
}

/// Advance stored TPS1 to one signed successor inside the caller's
/// transaction and report whether it changed; resubmitting the current exact
/// bytes is a no-op.
fn advance_state(
    connection: &Connection,
    stored: &StoredSnapshot,
    exact_tps1: &[u8],
    incoming: &IncomingPolicy,
) -> Result<bool, TrustPolicyRegistryErrorV1> {
    let IncomingPolicy {
        snapshot, digest, ..
    } = incoming;
    if exact_tps1 == stored.bytes.as_slice() {
        return Ok(false);
    }
    if snapshot.epoch <= stored.snapshot.epoch
        || snapshot.previous_snapshot_digest != Some(stored.digest)
    {
        return Err(TrustPolicyRegistryErrorV1::StaleSnapshot);
    }
    let epoch =
        i64::try_from(snapshot.epoch).map_err(|_| TrustPolicyRegistryErrorV1::InvalidSnapshot)?;
    connection
        .execute(
            "UPDATE deployment_trust_state SET epoch = ?1, full_digest = ?2, exact_bytes = ?3 WHERE singleton = 1",
            params![epoch, digest.as_slice(), exact_tps1],
        )
        .and_then(|_| audit(connection, "operator-successor", epoch, digest))
        .map(|()| true)
        .map_err(storage_unavailable)
}

/// Unix seconds of `time`; a time before the Unix epoch proves nothing.
fn utc_seconds(time: SystemTime) -> Result<u64, TrustPolicyRegistryErrorV1> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
        .ok_or(TrustPolicyRegistryErrorV1::TrustedTimeUnavailable)
}

/// Store the high-water mark; a value beyond the `SQLite` range saturates.
fn store_mark(connection: &Connection, mark: u64) -> rusqlite::Result<()> {
    connection
        .execute(
            "UPDATE deployment_trust_state SET utc_high_water = ?1 WHERE singleton = 1",
            params![i64::try_from(mark).unwrap_or(i64::MAX)],
        )
        .map(|_| ())
}

/// Read intact state and re-authenticate it against the release anchor.
fn read_trusted_state(
    connection: &Connection,
    release: &OperatorReleaseTrustV1,
) -> Result<StoredSnapshot, TrustPolicyRegistryErrorV1> {
    let stored = read_state(connection)?;
    authenticate(&stored.bytes, release).map_err(|_| TrustPolicyRegistryErrorV1::CorruptState)?;
    if stored.genesis_digest == release.genesis_digest {
        Ok(stored)
    } else {
        Err(TrustPolicyRegistryErrorV1::CorruptState)
    }
}

fn storage_unavailable<E>(_: E) -> TrustPolicyRegistryErrorV1 {
    TrustPolicyRegistryErrorV1::StorageUnavailable
}

/// The TPS1 operator-signature context of a deployment trust state store.
const OPERATOR_SIGNATURE_CONTEXT: &str = "deployment-operator";

/// Whether `exact_tps1` is a canonical TPS1 whose deployment-operator
/// signature verifies under `operator_public_key`.
///
/// This is how retained TPS1 evidence is checked against the currently
/// pinned operator key (ADR-136 Q17), independently of the TPS1 the state
/// store currently holds.
#[must_use]
pub fn tps1_signed_by_operator_v1(exact_tps1: &[u8], operator_public_key: &[u8; 32]) -> bool {
    TrustPolicySnapshotV1::from_canonical_cbor(exact_tps1).is_ok_and(|snapshot| {
        snapshot
            .verify_operator_signature_v1(operator_public_key, OPERATOR_SIGNATURE_CONTEXT)
            .is_ok()
    })
}

fn authenticate(
    bytes: &[u8],
    release: &OperatorReleaseTrustV1,
) -> Result<TrustPolicySnapshotV1, TrustPolicyRegistryErrorV1> {
    let snapshot = TrustPolicySnapshotV1::from_canonical_cbor(bytes)
        .map_err(|_| TrustPolicyRegistryErrorV1::InvalidSnapshot)?;
    if snapshot.policy_id != release.policy_id {
        return Err(TrustPolicyRegistryErrorV1::InvalidSnapshot);
    }
    snapshot
        .verify_operator_signature_v1(&release.operator_public_key, OPERATOR_SIGNATURE_CONTEXT)
        .map_err(|_| TrustPolicyRegistryErrorV1::InvalidOperatorSignature)?;
    Ok(snapshot)
}

const fn require_global_position(
    snapshot: &TrustPolicySnapshotV1,
) -> Result<(), TrustPolicyRegistryErrorV1> {
    if snapshot.effective_timeline_position == 0 {
        Ok(())
    } else {
        Err(TrustPolicyRegistryErrorV1::UnsupportedPosition)
    }
}

fn readable_expiry(snapshot: &TrustPolicySnapshotV1) -> Result<u64, TrustPolicyRegistryErrorV1> {
    parse_utc_seconds(&snapshot.offline_valid_through)
        .ok_or(TrustPolicyRegistryErrorV1::InvalidSnapshot)
}

fn verify_epf1(
    snapshot: &TrustPolicySnapshotV1,
    request: &GatewayEpf1TrustRequestV1<'_>,
) -> Epf1TrustVerdictV1 {
    let profile = ExecutionProfileV1::from_canonical_cbor(request.exact_epf1)
        .map_err(|_| TrustPolicyRegistryErrorV1::InvalidEpf1)?;
    let raw_epf1_digest = raw_digest(request.exact_epf1);
    if snapshot
        .revoked_artifact_digests
        .binary_search(&raw_epf1_digest)
        .is_ok()
        || snapshot
            .revoked_key_ids
            .binary_search_by(|key| key.as_str().cmp(request.signing_key_id))
            .is_ok()
    {
        return Err(TrustPolicyRegistryErrorV1::Revoked);
    }
    let signing_root = snapshot
        .trust_roots
        .iter()
        .find(|root| {
            root.key_id == request.signing_key_id
                && root.root_version == request.signing_root_version
        })
        .ok_or(TrustPolicyRegistryErrorV1::UnsupportedRoot)?;
    let minimum = snapshot
        .minimum_versions
        .iter()
        .find(|minimum| minimum.artifact_kind == "execution-profile")
        .ok_or(TrustPolicyRegistryErrorV1::UnsupportedVersion)?;
    if !profile.meets_minimum_version_v1(&minimum.semantic_version) {
        return Err(TrustPolicyRegistryErrorV1::UnsupportedVersion);
    }
    Ok((raw_epf1_digest, signing_root.clone()))
}

fn raw_digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Build a state file with `fill` in a new private directory beside `path`,
/// then link it to `path`. A partial file is never at `path`, an existing one
/// is never replaced, and only the new directory is removed.
fn publish_new_state(
    path: &Path,
    fill: impl FnOnce(&Path) -> Result<(), TrustPolicyRegistryErrorV1>,
) -> Result<(), TrustPolicyRegistryErrorV1> {
    // The directory of `path`, also when `path` is a bare file name.
    let directory = path.with_file_name(".");
    let staging = directory.join(format!(".trust-state-{}", ulid::Ulid::generate()));
    crate::protected_sqlite_namespace::refuse_reserved_database_path(path)
        .map_err(storage_unavailable)
        .and_then(|()| {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&staging)
                .map_err(storage_unavailable)
        })
        .and_then(|()| {
            let staged = staging.join("trust-state.db");
            let published = crate::sqlite::create_private_database_file(&staged)
                .map_err(storage_unavailable)
                .and_then(|()| fill(&staged))
                .and_then(|()| link_new_file(&staged, path, &directory));
            // A directory that cannot be removed holds no store at `path`.
            drop(std::fs::remove_dir_all(&staging));
            published
        })
}

/// Refuse an entry at `path`, a dangling link included, or a journal beside
/// it, which `SQLite` would replay into a new store.
fn refuse_existing_state(path: &Path) -> Result<(), TrustPolicyRegistryErrorV1> {
    let exists = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        std::fs::symlink_metadata(name).is_ok()
    };
    if exists("") {
        Err(TrustPolicyRegistryErrorV1::AlreadyProvisioned)
    } else if exists("-wal") || exists("-journal") {
        Err(TrustPolicyRegistryErrorV1::LeftoverJournal)
    } else {
        Ok(())
    }
}

/// Link the complete `staged` file to `path`, which must not exist, and sync
/// `directory` so that the new name is durable.
fn link_new_file(
    staged: &Path,
    path: &Path,
    directory: &Path,
) -> Result<(), TrustPolicyRegistryErrorV1> {
    std::fs::File::open(directory)
        .and_then(|parent| std::fs::hard_link(staged, path).and_then(|()| parent.sync_all()))
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => TrustPolicyRegistryErrorV1::AlreadyProvisioned,
            _ => TrustPolicyRegistryErrorV1::StorageUnavailable,
        })
}

/// Write the genesis state into the empty file at `staged`, then switch it to
/// `WAL` mode, which leaves no side file behind.
fn write_genesis(
    staged: &Path,
    release: &OperatorReleaseTrustV1,
    exact_tps1: &[u8],
    digest: &[u8; 32],
    mark: u64,
) -> Result<(), TrustPolicyRegistryErrorV1> {
    crate::sqlite::open_database_path(staged, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(storage_unavailable)
        .and_then(|mut connection| {
            connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .and_then(|transaction| {
                    transaction
                        .execute_batch(
                            "CREATE TABLE IF NOT EXISTS deployment_trust_state (
                                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                                policy_id TEXT NOT NULL, epoch INTEGER NOT NULL,
                                full_digest BLOB NOT NULL, exact_bytes BLOB NOT NULL,
                                genesis_digest BLOB NOT NULL,
                                utc_high_water INTEGER NOT NULL
                            );
                            CREATE TABLE IF NOT EXISTS deployment_trust_audit (
                                sequence INTEGER PRIMARY KEY, action TEXT NOT NULL,
                                epoch INTEGER NOT NULL, full_digest BLOB NOT NULL
                            );",
                        )
                        .and_then(|()| {
                            transaction.execute(
                                "INSERT INTO deployment_trust_state VALUES (1, ?1, 1, ?2, ?3, ?2, 0)",
                                params![&release.policy_id, digest.as_slice(), exact_tps1],
                            )
                        })
                        .and_then(|_| store_mark(&transaction, mark))
                        .and_then(|()| audit(&transaction, "operator-genesis", 1, digest))
                        .and_then(|()| transaction.commit())
                })
                .map_err(storage_unavailable)
        })
        .and_then(|()| open_connection(staged).map(drop))
}

/// Open an existing state file. Callers establish that the path exists, so an
/// unopenable or non-database file is corrupt state, not missing state.
fn open_connection(path: &Path) -> Result<Connection, TrustPolicyRegistryErrorV1> {
    use crate::sqlite::DatabasePathError;

    let connection = crate::sqlite::open_database_path(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|error| match error {
            DatabasePathError::NamespaceRefused => TrustPolicyRegistryErrorV1::StorageUnavailable,
            DatabasePathError::Operation(_) => TrustPolicyRegistryErrorV1::CorruptState,
        })?;
    connection
        .query_row("PRAGMA schema_version", [], |row| row.get::<_, i64>(0))
        .map_err(|error| {
            error
                .sqlite_error_code()
                .filter(|code| *code == ErrorCode::NotADatabase)
                .map_or(TrustPolicyRegistryErrorV1::StorageUnavailable, |_| {
                    TrustPolicyRegistryErrorV1::CorruptState
                })
        })?;
    let durable = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| {
            row.get::<_, String>(0)
        })
        .is_ok_and(|mode| mode == "wal")
        && connection
            .execute_batch("PRAGMA synchronous = FULL")
            .is_ok()
        && connection
            .query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0))
            .is_ok_and(|level| level == 2);
    durable
        .then_some(connection)
        .ok_or(TrustPolicyRegistryErrorV1::StorageUnavailable)
}

fn read_state(connection: &Connection) -> Result<StoredSnapshot, TrustPolicyRegistryErrorV1> {
    // One statement reads one database snapshot, so a concurrent advance cannot split the
    // state row from its audit row.
    let (policy_id, epoch, full_digest, bytes, genesis_digest, utc_high_water, audited): (
        String,
        i64,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        i64,
        bool,
    ) = connection
        .query_row(
            "SELECT policy_id, epoch, full_digest, exact_bytes, genesis_digest, utc_high_water,
                    EXISTS (SELECT 1 FROM deployment_trust_audit AS latest
                            WHERE latest.sequence = (SELECT max(sequence) FROM deployment_trust_audit)
                              AND latest.epoch = state.epoch
                              AND latest.full_digest = state.full_digest)
             FROM deployment_trust_state AS state WHERE singleton = 1",
            [],
            |row| row.try_into(),
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => TrustPolicyRegistryErrorV1::MissingState,
            _ => TrustPolicyRegistryErrorV1::CorruptState,
        })?;
    let snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&bytes)
        .map_err(|_| TrustPolicyRegistryErrorV1::CorruptState)?;
    let (genesis_digest, utc_high_water) = genesis_digest
        .as_slice()
        .try_into()
        .ok()
        .zip(u64::try_from(utc_high_water).ok())
        .ok_or(TrustPolicyRegistryErrorV1::CorruptState)?;
    let digest = raw_digest(&bytes);
    if policy_id != snapshot.policy_id
        || u64::try_from(epoch).ok() != Some(snapshot.epoch)
        || full_digest != digest
        || !audited
    {
        return Err(TrustPolicyRegistryErrorV1::CorruptState);
    }
    Ok(StoredSnapshot {
        snapshot,
        bytes,
        digest,
        genesis_digest,
        utc_high_water,
    })
}

fn audit(
    connection: &Connection,
    action: &str,
    epoch: i64,
    digest: &[u8; 32],
) -> rusqlite::Result<()> {
    connection
        .execute(
            "INSERT INTO deployment_trust_audit(action, epoch, full_digest) VALUES (?1, ?2, ?3)",
            params![action, epoch, digest.as_slice()],
        )
        .map(|_| ())
}

/// The epoch of the policy that `snapshot` succeeds, or `None` for the first one.
fn previous_epoch(
    connection: &Connection,
    snapshot: &TrustPolicySnapshotV1,
) -> Result<Option<u64>, TrustPolicyRegistryErrorV1> {
    snapshot
        .previous_snapshot_digest
        .map(|digest| audited_epoch(connection, &digest, snapshot.epoch))
        .transpose()
}

/// The epoch of the first audit record of the policy with `digest`, which
/// must be at least 1 and below `current_epoch`.
fn audited_epoch(
    connection: &Connection,
    digest: &[u8; 32],
    current_epoch: u64,
) -> Result<u64, TrustPolicyRegistryErrorV1> {
    connection
        .query_row(
            "SELECT epoch FROM deployment_trust_audit
             WHERE full_digest = ?1 ORDER BY sequence LIMIT 1",
            params![digest.as_slice()],
            |row| row.get::<_, i64>(0),
        )
        .ok()
        .and_then(|epoch| u64::try_from(epoch).ok())
        .filter(|epoch| (1..current_epoch).contains(epoch))
        .ok_or(TrustPolicyRegistryErrorV1::CorruptState)
}

/// Record an operator action that leaves the current TPS1 unchanged.
fn audit_current(connection: &Connection, action: &str) -> rusqlite::Result<()> {
    connection
        .execute(
            "INSERT INTO deployment_trust_audit(action, epoch, full_digest)
             SELECT ?1, epoch, full_digest FROM deployment_trust_state",
            params![action],
        )
        .map(|_| ())
}

fn parse_utc_seconds(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
        || [0..4, 5..7, 8..10, 11..13, 14..16, 17..19]
            .iter()
            .any(|range| !bytes[range.clone()].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    // Every field is already known to be ASCII digits, so decoding is total.
    let number = |start: usize, end: usize| {
        bytes[start..end]
            .iter()
            .fold(0_u16, |total, digit| total * 10 + u16::from(digit - b'0'))
    };
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let hour = number(11, 13);
    let minute = number(14, 16);
    let second = number(17, 19);
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day < 1 || day > days_in_month[usize::from(month - 1)] {
        return None;
    }
    let [year, month, day, hour, minute, second] =
        [year, month, day, hour, minute, second].map(i64::from);
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year / 400;
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let year_days = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + year_days - 719_468;
    u64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second).ok()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const TEST_NOW: u64 = 1_780_000_000;

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[29; 32])
    }

    fn signed(mut snapshot: TrustPolicySnapshotV1) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let message = snapshot.operator_signature_message_v1()?;
        snapshot.operator_signature = signer().sign(&message).to_bytes();
        Ok(snapshot.to_canonical_cbor()?)
    }

    /// The draft TPS1, valid through 9999 so provisioning under the wall clock
    /// never expires it.
    fn fixture_snapshot() -> Result<TrustPolicySnapshotV1, Box<dyn std::error::Error>> {
        let bytes = pos_conformance::draft_trust_policy_snapshot_bytes_v1()?;
        let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&bytes)?;
        "9999-12-31T23:59:59Z".clone_into(&mut snapshot.offline_valid_through);
        Ok(snapshot)
    }

    fn fixture_profile() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(pos_conformance::draft_execution_profile_bytes_v1(
            "deterministic-local-v1",
        )?)
    }

    fn release(snapshot: &TrustPolicySnapshotV1, genesis: &[u8]) -> OperatorReleaseTrustV1 {
        OperatorReleaseTrustV1::new(
            snapshot.policy_id.clone(),
            signer().verifying_key().to_bytes(),
            raw_digest(genesis),
            DeploymentClockV1::Local,
        )
    }

    fn request<'a>(
        snapshot: &'a TrustPolicySnapshotV1,
        profile: &'a [u8],
    ) -> GatewayEpf1TrustRequestV1<'a> {
        GatewayEpf1TrustRequestV1 {
            exact_epf1: profile,
            signing_key_id: &snapshot.trust_roots[0].key_id,
            signing_root_version: snapshot.trust_roots[0].root_version,
        }
    }

    #[test]
    fn registry_errors_have_stable_public_messages() {
        for (error, message) in [
            (
                TrustPolicyRegistryErrorV1::InvalidSnapshot,
                "invalid deployment TPS1 snapshot",
            ),
            (
                TrustPolicyRegistryErrorV1::InvalidOperatorSignature,
                "TPS1 operator signature is not trusted",
            ),
            (
                TrustPolicyRegistryErrorV1::InvalidGenesis,
                "TPS1 genesis does not match the operator release",
            ),
            (
                TrustPolicyRegistryErrorV1::MissingState,
                "deployment trust state is not provisioned",
            ),
            (
                TrustPolicyRegistryErrorV1::AlreadyProvisioned,
                "deployment trust state is already provisioned",
            ),
            (
                TrustPolicyRegistryErrorV1::LeftoverJournal,
                "a leftover -wal or -journal file of an earlier deployment trust state store exists",
            ),
            (
                TrustPolicyRegistryErrorV1::CorruptState,
                "deployment trust state is corrupt",
            ),
            (
                TrustPolicyRegistryErrorV1::StaleSnapshot,
                "TPS1 epoch or predecessor is stale",
            ),
            (
                TrustPolicyRegistryErrorV1::UnsupportedPosition,
                "global Gateway requires TPS1 position zero",
            ),
            (
                TrustPolicyRegistryErrorV1::Expired,
                "TPS1 offline validity has expired or is invalid",
            ),
            (
                TrustPolicyRegistryErrorV1::TrustedTimeRegressed,
                "host clock is before the UTC high-water mark",
            ),
            (
                TrustPolicyRegistryErrorV1::TrustedTimeUnavailable,
                "host clock cannot provide a UTC time",
            ),
            (
                TrustPolicyRegistryErrorV1::Revoked,
                "EPF1 artifact or signing root is revoked",
            ),
            (
                TrustPolicyRegistryErrorV1::UnsupportedRoot,
                "EPF1 signing root is not current",
            ),
            (
                TrustPolicyRegistryErrorV1::UnsupportedVersion,
                "EPF1 version is below the TPS1 minimum",
            ),
            (
                TrustPolicyRegistryErrorV1::InvalidEpf1,
                "EPF1 exact canonical artifact is invalid",
            ),
            (
                TrustPolicyRegistryErrorV1::StorageUnavailable,
                "deployment trust storage is unavailable",
            ),
        ] {
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn public_admission_uses_current_time_and_authenticated_state(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let anchor = release(&snapshot, &genesis);
        DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &anchor, &genesis)?;
        let mut registry = DeploymentTrustPolicyRegistryV1::open_current(&path, anchor)?;
        let profile = fixture_profile()?;
        let epoch =
            registry.with_admitted_epf1(&genesis, request(&snapshot, &profile), |proof| {
                Ok(proof.epoch())
            })?;
        assert_eq!(epoch, 1);
        Ok(())
    }

    #[test]
    fn reserved_native_namespace_refuses_provision_and_reopen_without_modifying_state(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let anchor = release(&snapshot, &genesis);
        DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &anchor, &genesis)?;
        let original = std::fs::read(&path)?;
        std::fs::create_dir(
            directory
                .path()
                .join(crate::protected_sqlite_namespace::COORDINATION_DIRECTORY),
        )?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::open_current(&path, anchor).err(),
            Some(TrustPolicyRegistryErrorV1::StorageUnavailable)
        );
        let new_path = directory.path().join("another.db");
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &new_path,
                &release(&snapshot, &genesis),
                &genesis
            ),
            Err(TrustPolicyRegistryErrorV1::StorageUnavailable)
        );
        assert_eq!(std::fs::read(&path)?, original);
        assert!(!new_path.exists());
        Ok(())
    }

    #[test]
    fn reserved_literal_memory_name_cannot_be_provisioned() -> Result<(), Box<dyn std::error::Error>>
    {
        const CHILD: &str = "PIGLOROS_NAMESPACE_TRUST_MEMORY_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let directory = tempfile::tempdir()?;
            std::fs::create_dir(
                directory
                    .path()
                    .join(crate::protected_sqlite_namespace::COORDINATION_DIRECTORY),
            )?;
            // This process runs only this exact test, so its owned cwd cannot
            // affect parallel tests or a caller-supplied directory.
            std::env::set_current_dir(directory.path())?;
            let snapshot = fixture_snapshot()?;
            let genesis = signed(snapshot.clone())?;
            let anchor = release(&snapshot, &genesis);
            assert_eq!(
                DeploymentTrustPolicyRegistryV1::provision_explicit(
                    Path::new(":memory:"),
                    &anchor,
                    &genesis
                ),
                Err(TrustPolicyRegistryErrorV1::StorageUnavailable)
            );
            assert!(!Path::new(":memory:").exists());
            assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);
            return Ok(());
        }
        run_isolated_namespace_case(
            "trust_policy_registry::tests::reserved_literal_memory_name_cannot_be_provisioned",
            CHILD,
        )
    }

    #[test]
    fn implicit_native_uri_target_is_checked_before_literal_trust_file_creation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "PIGLOROS_NAMESPACE_TRUST_URI_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let root = tempfile::tempdir()?;
            let private = root.path().join("private");
            let ordinary = root.path().join("ordinary");
            std::fs::create_dir(&private)?;
            std::fs::create_dir(&ordinary)?;
            let native = private.join("trust.db");
            drop(crate::sqlite::SqliteStore::open(
                native.to_str().ok_or("fixture path is not UTF-8")?,
            )?);
            let original = std::fs::read(&native)?;
            std::fs::create_dir(
                private.join(crate::protected_sqlite_namespace::COORDINATION_DIRECTORY),
            )?;
            std::env::set_current_dir(&ordinary)?;
            let uri = format!(
                "file:{}",
                native.to_str().ok_or("fixture path is not UTF-8")?
            );
            let literal = Path::new(&uri);
            std::fs::create_dir_all(literal.parent().ok_or("literal fixture parent missing")?)?;
            crate::protected_sqlite_namespace::refuse_reserved_path(literal)?;
            let snapshot = fixture_snapshot()?;
            let genesis = signed(snapshot.clone())?;
            let anchor = release(&snapshot, &genesis);
            assert_eq!(
                DeploymentTrustPolicyRegistryV1::provision_explicit(literal, &anchor, &genesis),
                Err(TrustPolicyRegistryErrorV1::StorageUnavailable)
            );
            assert!(!literal.exists());
            assert_eq!(std::fs::read(&native)?, original);
            return Ok(());
        }
        run_isolated_namespace_case("trust_policy_registry::tests::implicit_native_uri_target_is_checked_before_literal_trust_file_creation", CHILD)
    }

    fn run_isolated_namespace_case(
        name: &str,
        child_flag: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", name, "--nocapture", "--format=pretty"])
            .env(child_flag, "1")
            .output()?;
        assert!(
            output.status.success(),
            "isolated namespace refusal failed: {output:?}"
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"));
        Ok(())
    }

    #[test]
    fn genesis_rejects_wrong_anchor_shape_and_nonzero_position(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let anchor = release(&snapshot, &genesis);
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &anchor, b"not TPS1"),
            Err(TrustPolicyRegistryErrorV1::InvalidSnapshot)
        );
        let wrong_policy = OperatorReleaseTrustV1::new(
            "another-policy".to_owned(),
            signer().verifying_key().to_bytes(),
            raw_digest(&genesis),
            DeploymentClockV1::Local,
        );
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &wrong_policy, &genesis),
            Err(TrustPolicyRegistryErrorV1::InvalidSnapshot)
        );
        let wrong_genesis = OperatorReleaseTrustV1::new(
            snapshot.policy_id.clone(),
            signer().verifying_key().to_bytes(),
            [7; 32],
            DeploymentClockV1::Local,
        );
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &wrong_genesis, &genesis),
            Err(TrustPolicyRegistryErrorV1::InvalidGenesis)
        );
        let mut epoch_two = snapshot.clone();
        epoch_two.epoch = 2;
        let epoch_two_bytes = signed(epoch_two.clone())?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&epoch_two, &epoch_two_bytes),
                &epoch_two_bytes
            ),
            Err(TrustPolicyRegistryErrorV1::InvalidGenesis)
        );
        let mut predecessor = snapshot.clone();
        predecessor.previous_snapshot_digest = Some([8; 32]);
        let predecessor_bytes = signed(predecessor.clone())?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&predecessor, &predecessor_bytes),
                &predecessor_bytes
            ),
            Err(TrustPolicyRegistryErrorV1::InvalidGenesis)
        );
        let mut nonzero = snapshot;
        nonzero.effective_timeline_position = 1;
        let nonzero_bytes = signed(nonzero.clone())?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&nonzero, &nonzero_bytes),
                &nonzero_bytes
            ),
            Err(TrustPolicyRegistryErrorV1::UnsupportedPosition)
        );
        Ok(())
    }

    #[test]
    fn genesis_requires_explicit_provisioning_and_reopens_with_signature(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let anchor = release(&snapshot, &genesis);
        assert!(matches!(
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis)),
            Err(TrustPolicyRegistryErrorV1::MissingState)
        ));
        DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &anchor, &genesis)?;
        assert_eq!(std::fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &anchor, &genesis),
            Err(TrustPolicyRegistryErrorV1::AlreadyProvisioned)
        );
        let mut registry = DeploymentTrustPolicyRegistryV1::open_current(&path, anchor)?;
        let profile = fixture_profile()?;
        let evidence = registry.with_admitted_epf1_at(
            &genesis,
            request(&snapshot, &profile),
            TEST_NOW,
            |proof| {
                Ok((
                    proof.epoch(),
                    proof.digest(),
                    proof.raw_epf1_digest(),
                    proof.signing_root().clone(),
                ))
            },
        )?;
        assert_eq!(evidence.3, snapshot.trust_roots[0]);
        assert_eq!(evidence.0, 1);
        assert_eq!(evidence.1, raw_digest(&genesis));
        assert_eq!(evidence.2, raw_digest(&profile));
        Ok(())
    }

    #[test]
    fn successor_is_durable_and_stale_epoch_fails_closed() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let anchor = release(&snapshot, &genesis);
        DeploymentTrustPolicyRegistryV1::provision_explicit(&path, &anchor, &genesis)?;
        let mut successor = snapshot.clone();
        successor.epoch = 2;
        successor.previous_snapshot_digest = Some(raw_digest(&genesis));
        let successor_bytes = signed(successor.clone())?;
        let profile = fixture_profile()?;
        let mut registry = DeploymentTrustPolicyRegistryV1::open_current(&path, anchor)?;
        registry.with_admitted_epf1_at(
            &successor_bytes,
            request(&successor, &profile),
            TEST_NOW,
            |_| Ok(()),
        )?;
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &genesis,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::StaleSnapshot)
        ));
        drop(registry);
        let mut reopened =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        reopened.with_admitted_epf1_at(
            &successor_bytes,
            request(&successor, &profile),
            TEST_NOW,
            |_| Ok(()),
        )?;
        let audit_count: i64 = reopened.connection.query_row(
            "SELECT COUNT(*) FROM deployment_trust_audit",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(audit_count, 2);
        Ok(())
    }

    #[test]
    fn forged_position_and_raw_digest_revocation_reject() -> Result<(), Box<dyn std::error::Error>>
    {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        DeploymentTrustPolicyRegistryV1::provision_explicit(
            &path,
            &release(&snapshot, &genesis),
            &genesis,
        )?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        let profile = fixture_profile()?;
        let mut nonzero = snapshot.clone();
        nonzero.epoch = 2;
        nonzero.previous_snapshot_digest = Some(raw_digest(&genesis));
        nonzero.effective_timeline_position = 1;
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &signed(nonzero)?,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::UnsupportedPosition)
        ));
        let mut revoked = snapshot.clone();
        revoked.epoch = 2;
        revoked.previous_snapshot_digest = Some(raw_digest(&genesis));
        revoked.revoked_artifact_digests.push(raw_digest(&profile));
        let revoked_bytes = signed(revoked)?;
        let mut callback_called = false;
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &revoked_bytes,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| {
                    callback_called = true;
                    Ok(())
                }
            ),
            Err(TrustPolicyRegistryErrorV1::Revoked)
        ));
        assert!(!callback_called);
        drop(registry);
        let mut reopened =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        assert!(matches!(
            reopened.with_admitted_epf1_at(
                &genesis,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::StaleSnapshot)
        ));
        assert!(matches!(
            reopened.with_admitted_epf1_at(
                &revoked_bytes,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::Revoked)
        ));
        Ok(())
    }

    #[test]
    fn revoked_key_and_embedded_digest_distinction() -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let profile = fixture_profile()?;
        for revoke_key in [true, false] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("trust.db");
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&snapshot, &genesis),
                &genesis,
            )?;
            let mut registry =
                DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
            let mut revoked_key = snapshot.clone();
            revoked_key.epoch = 2;
            revoked_key.previous_snapshot_digest = Some(raw_digest(&genesis));
            if revoke_key {
                revoked_key
                    .revoked_key_ids
                    .push(snapshot.trust_roots[0].key_id.clone());
            } else {
                let embedded = ExecutionProfileV1::from_canonical_cbor(&profile)?.profile_digest;
                assert_ne!(embedded, raw_digest(&profile));
                revoked_key.revoked_artifact_digests.push(embedded);
            }
            let result = registry.with_admitted_epf1_at(
                &signed(revoked_key)?,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(()),
            );
            if revoke_key {
                assert!(matches!(result, Err(TrustPolicyRegistryErrorV1::Revoked)));
            } else {
                result?;
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_signature_expiry_root_and_state_reject() -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        DeploymentTrustPolicyRegistryV1::provision_explicit(
            &path,
            &release(&snapshot, &genesis),
            &genesis,
        )?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        let profile = fixture_profile()?;
        let mut forged = snapshot.clone();
        forged.epoch = 2;
        let forged_bytes = forged.to_canonical_cbor()?;
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &forged_bytes,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::InvalidOperatorSignature)
        ));
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &genesis,
                request(&snapshot, &profile),
                u64::MAX,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::Expired)
        ));
        let bad_root = GatewayEpf1TrustRequestV1 {
            exact_epf1: &profile,
            signing_key_id: "foreign",
            signing_root_version: 1,
        };
        assert!(matches!(
            registry.with_admitted_epf1_at(&genesis, bad_root, TEST_NOW, |_| Ok(())),
            Err(TrustPolicyRegistryErrorV1::UnsupportedRoot)
        ));
        let mut discontinuous = snapshot.clone();
        discontinuous.epoch = 2;
        discontinuous.previous_snapshot_digest = Some([9; 32]);
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &signed(discontinuous)?,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::StaleSnapshot)
        ));
        let mut same_epoch_changed = snapshot.clone();
        same_epoch_changed.offline_valid_through = "2031-01-01T00:00:00Z".to_owned();
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &signed(same_epoch_changed)?,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::StaleSnapshot)
        ));
        let invalid_epf1 = GatewayEpf1TrustRequestV1 {
            exact_epf1: b"not canonical EPF1",
            signing_key_id: &snapshot.trust_roots[0].key_id,
            signing_root_version: snapshot.trust_roots[0].root_version,
        };
        assert!(matches!(
            registry.with_admitted_epf1_at(&genesis, invalid_epf1, TEST_NOW, |_| Ok(())),
            Err(TrustPolicyRegistryErrorV1::InvalidEpf1)
        ));
        drop(registry);
        let foreign_release = OperatorReleaseTrustV1::new(
            snapshot.policy_id.clone(),
            SigningKey::from_bytes(&[30; 32]).verifying_key().to_bytes(),
            raw_digest(&genesis),
            DeploymentClockV1::Local,
        );
        assert!(matches!(
            DeploymentTrustPolicyRegistryV1::open_current(&path, foreign_release),
            Err(TrustPolicyRegistryErrorV1::CorruptState)
        ));
        let connection = Connection::open(&path)?;
        connection.execute(
            "UPDATE deployment_trust_state SET full_digest = ?1 WHERE singleton = 1",
            params![vec![0_u8; 32]],
        )?;
        assert!(matches!(
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis)),
            Err(TrustPolicyRegistryErrorV1::CorruptState)
        ));
        Ok(())
    }

    #[test]
    fn denied_signed_successors_still_advance_policy() -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let profile = fixture_profile()?;
        for drop_minimum in [false, true] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("trust.db");
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&snapshot, &genesis),
                &genesis,
            )?;
            let mut registry =
                DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
            let mut successor = snapshot.clone();
            successor.epoch = 2;
            successor.previous_snapshot_digest = Some(raw_digest(&genesis));
            // A missing execution-profile minimum fails closed, like one
            // the EPF1 does not meet.
            if drop_minimum {
                successor
                    .minimum_versions
                    .retain(|minimum| minimum.artifact_kind != "execution-profile");
            } else {
                let minimum = successor
                    .minimum_versions
                    .iter_mut()
                    .find(|minimum| minimum.artifact_kind == "execution-profile")
                    .ok_or_else(|| std::io::Error::other("execution-profile minimum"))?;
                minimum.semantic_version = "999.0.0".to_owned();
            }
            let expected = TrustPolicyRegistryErrorV1::UnsupportedVersion;
            let result = registry.with_admitted_epf1_at(
                &signed(successor)?,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(()),
            );
            assert_eq!(result.err(), Some(expected));
            assert!(matches!(
                registry.with_admitted_epf1_at(
                    &genesis,
                    request(&snapshot, &profile),
                    TEST_NOW,
                    |_| Ok(())
                ),
                Err(TrustPolicyRegistryErrorV1::StaleSnapshot)
            ));
        }
        Ok(())
    }

    #[test]
    fn utc_expiry_parser_rejects_malformed_and_handles_leap_days() {
        assert_eq!(parse_utc_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc_seconds("1970-01-02T00:00:00Z"), Some(86_400));
        assert!(parse_utc_seconds("2024-02-29T23:59:59Z").is_some());
        assert_eq!(parse_utc_seconds("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_utc_seconds("2024-13-01T00:00:00Z"), None);
        assert_eq!(parse_utc_seconds("2024-01-01T00:00:60Z"), None);
        assert_eq!(parse_utc_seconds("2030-01-01"), None);
        assert!(parse_utc_seconds("2000-02-29T00:00:00Z").is_some());
        assert_eq!(parse_utc_seconds("1900-02-29T00:00:00Z"), None);
    }

    type Provisioned = (
        tempfile::TempDir,
        PathBuf,
        TrustPolicySnapshotV1,
        Vec<u8>,
        Vec<u8>,
    );

    fn provisioned() -> Result<Provisioned, Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        DeploymentTrustPolicyRegistryV1::provision_explicit(
            &path,
            &release(&snapshot, &genesis),
            &genesis,
        )?;
        Ok((directory, path, snapshot, genesis, fixture_profile()?))
    }

    #[test]
    fn unreadable_expiry_is_rejected_before_state_advances(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for expiry in ["unparseable", "2030-01-01T00:00:00+00:00"] {
            let (_directory, path, snapshot, genesis, profile) = provisioned()?;
            let mut registry =
                DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
            let mut successor = snapshot.clone();
            successor.epoch = 2;
            successor.previous_snapshot_digest = Some(raw_digest(&genesis));
            successor.offline_valid_through = expiry.to_owned();
            assert_eq!(
                registry
                    .with_admitted_epf1_at(
                        &signed(successor)?,
                        request(&snapshot, &profile),
                        TEST_NOW,
                        |_| Ok(())
                    )
                    .err(),
                Some(TrustPolicyRegistryErrorV1::InvalidSnapshot),
                "{expiry}"
            );
            registry.with_admitted_epf1_at(
                &genesis,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(()),
            )?;
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let mut unreadable = fixture_snapshot()?;
        unreadable.offline_valid_through = "2030-01-01T00:00:00+00:00".to_owned();
        let genesis = signed(unreadable.clone())?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&unreadable, &genesis),
                &genesis
            ),
            Err(TrustPolicyRegistryErrorV1::InvalidSnapshot)
        );
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn unopenable_or_non_database_state_is_corrupt() -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let directory = tempfile::tempdir()?;
        let garbage = directory.path().join("garbage.db");
        std::fs::write(&garbage, [0x5a; 4096])?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::open_current(&garbage, release(&snapshot, &genesis))
                .err(),
            Some(TrustPolicyRegistryErrorV1::CorruptState)
        );
        let not_a_file = directory.path().join("not-a-file.db");
        std::fs::create_dir(&not_a_file)?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::open_current(
                &not_a_file,
                release(&snapshot, &genesis)
            )
            .err(),
            Some(TrustPolicyRegistryErrorV1::CorruptState)
        );
        Ok(())
    }

    #[test]
    fn provisioning_without_a_writable_location_is_storage_unavailable(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("missing").join("trust.db");
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&snapshot, &genesis),
                &genesis
            ),
            Err(TrustPolicyRegistryErrorV1::StorageUnavailable)
        );
        Ok(())
    }

    #[test]
    fn reopen_rejects_every_tampered_state_shape() -> Result<(), Box<dyn std::error::Error>> {
        for (tamper, expected) in [
            (
                "DELETE FROM deployment_trust_state",
                TrustPolicyRegistryErrorV1::MissingState,
            ),
            (
                "DROP TABLE deployment_trust_state",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET exact_bytes = x'00'",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET genesis_digest = zeroblob(31)",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET genesis_digest = zeroblob(32)",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET utc_high_water = -1",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "DELETE FROM deployment_trust_audit",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET policy_id = 'another-policy'",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET epoch = 2",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_audit SET full_digest = zeroblob(32)",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET epoch = 2;
                 UPDATE deployment_trust_audit SET epoch = 2",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
            (
                "UPDATE deployment_trust_state SET full_digest = zeroblob(32);
                 UPDATE deployment_trust_audit SET full_digest = zeroblob(32)",
                TrustPolicyRegistryErrorV1::CorruptState,
            ),
        ] {
            let (_directory, path, snapshot, genesis, _) = provisioned()?;
            Connection::open(&path)?.execute_batch(tamper)?;
            assert_eq!(
                DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))
                    .err(),
                Some(expected),
                "{tamper}"
            );
        }
        Ok(())
    }

    #[test]
    fn admission_rechecks_state_tampered_after_open() -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        Connection::open(&path)?.execute(
            "UPDATE deployment_trust_state SET genesis_digest = zeroblob(32)",
            [],
        )?;
        assert_eq!(
            registry
                .with_admitted_epf1_at(&genesis, request(&snapshot, &profile), TEST_NOW, |_| {
                    Ok(())
                })
                .err(),
            Some(TrustPolicyRegistryErrorV1::CorruptState)
        );
        Ok(())
    }

    #[test]
    fn replaced_state_file_denies_new_admission() -> Result<(), Box<dyn std::error::Error>> {
        let (directory, path, snapshot, genesis, profile) = provisioned()?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        let replacement = directory.path().join("replacement.db");
        std::fs::copy(&path, &replacement)?;
        std::fs::rename(&replacement, &path)?;
        assert_eq!(
            registry
                .with_admitted_epf1_at(&genesis, request(&snapshot, &profile), TEST_NOW, |_| {
                    Ok(())
                })
                .err(),
            Some(TrustPolicyRegistryErrorV1::CorruptState)
        );
        Ok(())
    }

    #[test]
    fn successor_epoch_beyond_storage_range_is_invalid() -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        let mut successor = snapshot.clone();
        successor.epoch = u64::MAX;
        successor.previous_snapshot_digest = Some(raw_digest(&genesis));
        assert_eq!(
            registry
                .with_admitted_epf1_at(
                    &signed(successor)?,
                    request(&snapshot, &profile),
                    TEST_NOW,
                    |_| Ok(())
                )
                .err(),
            Some(TrustPolicyRegistryErrorV1::InvalidSnapshot)
        );
        Ok(())
    }

    #[test]
    fn successor_write_failure_is_storage_unavailable() -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        Connection::open(&path)?.execute_batch(
            "CREATE TRIGGER deny_successor BEFORE UPDATE ON deployment_trust_state
             BEGIN SELECT RAISE(ABORT, 'denied'); END;",
        )?;
        let mut successor = snapshot.clone();
        successor.epoch = 2;
        successor.previous_snapshot_digest = Some(raw_digest(&genesis));
        assert_eq!(
            registry
                .with_admitted_epf1_at(
                    &signed(successor)?,
                    request(&snapshot, &profile),
                    TEST_NOW,
                    |_| Ok(())
                )
                .err(),
            Some(TrustPolicyRegistryErrorV1::StorageUnavailable)
        );
        Ok(())
    }

    #[test]
    fn removal_of_live_state_path_denies_new_admission() -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        DeploymentTrustPolicyRegistryV1::provision_explicit(
            &path,
            &release(&snapshot, &genesis),
            &genesis,
        )?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        std::fs::remove_file(&path)?;
        let profile = fixture_profile()?;
        assert!(matches!(
            registry.with_admitted_epf1_at(
                &genesis,
                request(&snapshot, &profile),
                TEST_NOW,
                |_| Ok(())
            ),
            Err(TrustPolicyRegistryErrorV1::MissingState)
        ));
        Ok(())
    }

    const MARGIN: u64 = 3_600;

    fn air_gapped(snapshot: &TrustPolicySnapshotV1, genesis: &[u8]) -> OperatorReleaseTrustV1 {
        OperatorReleaseTrustV1 {
            clock: DeploymentClockV1::AirGapped {
                drift_margin_seconds: MARGIN,
            },
            ..release(snapshot, genesis)
        }
    }

    fn stored_row(path: &Path) -> Result<(i64, i64), Box<dyn std::error::Error>> {
        Ok(Connection::open(path)?.query_row(
            "SELECT epoch, utc_high_water FROM deployment_trust_state",
            [],
            |row| row.try_into(),
        )?)
    }

    fn successor_of(snapshot: &TrustPolicySnapshotV1, genesis: &[u8]) -> TrustPolicySnapshotV1 {
        let mut successor = snapshot.clone();
        successor.epoch = 2;
        successor.previous_snapshot_digest = Some(raw_digest(genesis));
        successor
    }

    #[test]
    fn clock_denials_change_no_state() -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let expiry = readable_expiry(&snapshot)?;
        let successor = signed(successor_of(&snapshot, &genesis))?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, air_gapped(&snapshot, &genesis))?;
        let mut admit = |tps1: &[u8], now| {
            registry
                .with_admitted_epf1_at(tps1, request(&snapshot, &profile), now, |_| Ok(()))
                .err()
        };
        assert_eq!(
            admit(&successor, expiry - MARGIN + 1),
            Some(TrustPolicyRegistryErrorV1::Expired)
        );
        assert_eq!(
            admit(&successor, u64::MAX),
            Some(TrustPolicyRegistryErrorV1::Expired)
        );
        assert_eq!(stored_row(&path)?, (1, 0));
        assert_eq!(admit(&genesis, TEST_NOW), None);
        let mark = i64::try_from(TEST_NOW)?;
        assert_eq!(stored_row(&path)?, (1, mark));
        assert_eq!(
            admit(&successor, TEST_NOW - 1),
            Some(TrustPolicyRegistryErrorV1::TrustedTimeRegressed)
        );
        assert_eq!(stored_row(&path)?, (1, mark));
        assert_eq!(admit(&genesis, TEST_NOW), None);
        assert_eq!(admit(&successor, expiry - MARGIN), None);
        assert_eq!(stored_row(&path)?, (2, i64::try_from(expiry - MARGIN)?));
        Ok(())
    }

    #[test]
    fn a_denied_epf1_keeps_the_successor_and_not_the_mark() -> Result<(), Box<dyn std::error::Error>>
    {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let mut revoked = successor_of(&snapshot, &genesis);
        revoked.revoked_artifact_digests.push(raw_digest(&profile));
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, air_gapped(&snapshot, &genesis))?;
        assert_eq!(
            registry
                .with_admitted_epf1_at(
                    &signed(revoked)?,
                    request(&snapshot, &profile),
                    TEST_NOW,
                    |_| Ok(())
                )
                .err(),
            Some(TrustPolicyRegistryErrorV1::Revoked)
        );
        assert_eq!(stored_row(&path)?, (2, 0));
        Ok(())
    }

    #[test]
    fn a_local_clock_ignores_the_mark_and_admits_until_expiry(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let expiry = readable_expiry(&snapshot)?;
        let successor = signed(successor_of(&snapshot, &genesis))?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        Connection::open(&path)?.execute_batch(
            "UPDATE deployment_trust_state SET utc_high_water = 9223372036854775807;
             CREATE TRIGGER deny_mark BEFORE UPDATE OF utc_high_water ON deployment_trust_state
             BEGIN SELECT RAISE(ABORT, 'denied'); END;",
        )?;
        let mut admit = |tps1: &[u8], now| {
            registry
                .with_admitted_epf1_at(tps1, request(&snapshot, &profile), now, |_| Ok(()))
                .err()
        };
        assert_eq!(
            admit(&successor, expiry + 1),
            Some(TrustPolicyRegistryErrorV1::Expired)
        );
        assert_eq!(admit(&genesis, expiry), None);
        assert_eq!(admit(&genesis, TEST_NOW), None);
        assert_eq!(stored_row(&path)?, (1, i64::MAX));
        Ok(())
    }

    #[test]
    fn a_failed_mark_write_admits_nothing() -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, air_gapped(&snapshot, &genesis))?;
        Connection::open(&path)?.execute_batch(
            "CREATE TRIGGER deny_mark BEFORE UPDATE OF utc_high_water ON deployment_trust_state
             BEGIN SELECT RAISE(ABORT, 'denied'); END;",
        )?;
        let successor = signed(successor_of(&snapshot, &genesis))?;
        assert_eq!(
            registry
                .with_admitted_epf1_at(&successor, request(&snapshot, &profile), TEST_NOW, |_| Ok(
                    ()
                ))
                .err(),
            Some(TrustPolicyRegistryErrorV1::StorageUnavailable)
        );
        assert_eq!(stored_row(&path)?, (1, 0));
        Ok(())
    }

    fn at(now: u64) -> SystemTime {
        UNIX_EPOCH + std::time::Duration::from_secs(now)
    }

    #[test]
    fn each_epf1_gets_its_own_verdict_from_one_policy() -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        let good = request(&snapshot, &profile);
        let foreign = GatewayEpf1TrustRequestV1 {
            signing_key_id: "foreign",
            ..good
        };
        let damaged = GatewayEpf1TrustRequestV1 {
            exact_epf1: b"not canonical EPF1",
            ..good
        };
        let (current, verdicts) =
            registry.verify_current_epf1s(&[foreign, good, damaged], at(TEST_NOW))?;
        assert_eq!(current.bytes(), genesis);
        assert_eq!(
            verdicts,
            [
                Err(TrustPolicyRegistryErrorV1::UnsupportedRoot),
                Ok((raw_digest(&profile), snapshot.trust_roots[0].clone())),
                Err(TrustPolicyRegistryErrorV1::InvalidEpf1),
            ]
        );
        assert!(registry
            .verify_current_epf1s(&[], at(TEST_NOW))?
            .1
            .is_empty());
        Ok(())
    }

    #[test]
    fn an_open_registry_applies_a_successor_from_another_connection(
    ) -> Result<(), Box<dyn std::error::Error>> {
        type Change = fn(&mut TrustPolicySnapshotV1, [u8; 32]);
        let changes: [(Change, TrustPolicyRegistryErrorV1); 5] = [
            (
                |policy, epf1| policy.revoked_artifact_digests.push(epf1),
                TrustPolicyRegistryErrorV1::Revoked,
            ),
            (
                |policy, _| {
                    let revoked = policy.trust_roots[0].key_id.clone();
                    policy.revoked_key_ids.push(revoked);
                },
                TrustPolicyRegistryErrorV1::Revoked,
            ),
            (
                |policy, _| policy.trust_roots[0].root_version += 1,
                TrustPolicyRegistryErrorV1::UnsupportedRoot,
            ),
            (
                |policy, _| {
                    policy
                        .minimum_versions
                        .retain(|minimum| minimum.artifact_kind != "execution-profile");
                },
                TrustPolicyRegistryErrorV1::UnsupportedVersion,
            ),
            (
                |policy, _| {
                    for minimum in &mut policy.minimum_versions {
                        "999.0.0".clone_into(&mut minimum.semantic_version);
                    }
                },
                TrustPolicyRegistryErrorV1::UnsupportedVersion,
            ),
        ];
        for (change, refusal) in changes {
            let (_directory, path, snapshot, genesis, profile) = provisioned()?;
            let open = || {
                DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))
            };
            let registry = open()?;
            let mut successor = successor_of(&snapshot, &genesis);
            change(&mut successor, raw_digest(&profile));
            let successor = signed(successor)?;
            open()?.advance_at(&successor, TEST_NOW)?;
            let (current, verdicts) =
                registry.verify_current_epf1s(&[request(&snapshot, &profile)], at(TEST_NOW))?;
            assert_eq!(current.bytes(), successor);
            assert_eq!(verdicts, [Err(refusal)]);
        }
        Ok(())
    }

    #[test]
    fn a_read_during_an_advance_sees_one_whole_policy() -> Result<(), Box<dyn std::error::Error>> {
        const LAST_EPOCH: u64 = 40;
        let (_directory, path, snapshot, genesis, _) = provisioned()?;
        let open =
            || DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis));
        let (reader, mut operator) = (open()?, open()?);
        let mut successors = Vec::new();
        let mut previous = genesis.clone();
        for epoch in 2..=LAST_EPOCH {
            let mut successor = successor_of(&snapshot, &previous);
            successor.epoch = epoch;
            previous = signed(successor)?;
            successors.push(previous.clone());
        }
        let advances = std::thread::spawn(move || {
            successors
                .iter()
                .try_for_each(|tps1| operator.advance_at(tps1, TEST_NOW).map(|_| ()))
        });
        while !advances.is_finished() {
            reader.verify_current_epf1s(&[], at(TEST_NOW))?;
        }
        assert_eq!(advances.join().ok(), Some(Ok(())));
        let (current, _) = reader.verify_current_epf1s(&[], at(TEST_NOW))?;
        assert_eq!(current.snapshot().epoch, LAST_EPOCH);
        Ok(())
    }

    #[test]
    fn the_policy_before_is_found_by_the_digest_the_current_one_names(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        let read = |registry: &DeploymentTrustPolicyRegistryV1| {
            registry
                .verify_current_epf1_with_previous_epoch(request(&snapshot, &profile), at(TEST_NOW))
                .map(|(current, epoch)| (current.bytes().to_vec(), epoch))
        };
        assert_eq!(read(&registry)?, (genesis.clone(), None));
        let second = signed(successor_of(&snapshot, &genesis))?;
        registry.advance_at(&second, TEST_NOW)?;
        // An operator action adds a record of the current policy, not of the one before.
        DeploymentTrustPolicyRegistryV1::reset_clock_at(
            &path,
            release(&snapshot, &genesis),
            TEST_NOW,
        )?;
        assert_eq!(read(&registry)?, (second.clone(), Some(1)));
        let mut third = successor_of(&snapshot, &second);
        third.epoch = 3;
        let third = signed(third)?;
        registry.advance_at(&third, TEST_NOW)?;
        assert_eq!(read(&registry)?, (third, Some(2)));
        Ok(())
    }

    #[test]
    fn a_policy_before_without_a_usable_record_is_corrupt_state(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for tamper in [
            "DELETE FROM deployment_trust_audit WHERE epoch = 1",
            "UPDATE deployment_trust_audit SET epoch = -1 WHERE epoch = 1",
            "UPDATE deployment_trust_audit SET epoch = 0 WHERE epoch = 1",
            "UPDATE deployment_trust_audit SET epoch = 2 WHERE epoch = 1",
        ] {
            let (_directory, path, snapshot, genesis, profile) = provisioned()?;
            let mut registry =
                DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
            registry.advance_at(&signed(successor_of(&snapshot, &genesis))?, TEST_NOW)?;
            Connection::open(&path)?.execute(tamper, [])?;
            assert_eq!(
                registry
                    .verify_current_epf1_with_previous_epoch(
                        request(&snapshot, &profile),
                        at(TEST_NOW)
                    )
                    .err(),
                Some(TrustPolicyRegistryErrorV1::CorruptState),
                "{tamper}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_refused_epf1_answers_no_policy_before() -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        let foreign = GatewayEpf1TrustRequestV1 {
            signing_key_id: "foreign",
            ..request(&snapshot, &profile)
        };
        assert!(registry
            .verify_current_epf1_with_previous_epoch(foreign, at(TEST_NOW))
            .is_err());
        std::fs::remove_file(&path)?;
        assert!(registry
            .verify_current_epf1_with_previous_epoch(request(&snapshot, &profile), at(TEST_NOW))
            .is_err());
        Ok(())
    }

    #[test]
    fn a_verification_compares_the_clock_and_writes_no_mark(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let expiry = readable_expiry(&snapshot)?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, air_gapped(&snapshot, &genesis))?;
        let refusal = |registry: &DeploymentTrustPolicyRegistryV1, now| {
            registry
                .verify_current_epf1s(&[request(&snapshot, &profile)], now)
                .err()
        };
        assert_eq!(refusal(&registry, at(expiry - MARGIN)), None);
        assert_eq!(stored_row(&path)?, (1, 0));
        registry.advance_at(&genesis, TEST_NOW)?;
        let mark = i64::try_from(TEST_NOW)?;
        assert_eq!(refusal(&registry, at(TEST_NOW)), None);
        for (now, expected) in [
            (
                at(TEST_NOW - 1),
                TrustPolicyRegistryErrorV1::TrustedTimeRegressed,
            ),
            (at(expiry - MARGIN + 1), TrustPolicyRegistryErrorV1::Expired),
            (
                UNIX_EPOCH - std::time::Duration::from_secs(1),
                TrustPolicyRegistryErrorV1::TrustedTimeUnavailable,
            ),
        ] {
            assert_eq!(refusal(&registry, now), Some(expected));
        }
        assert_eq!(stored_row(&path)?, (1, mark));
        Ok(())
    }

    #[test]
    fn a_verification_refuses_state_tampered_after_open() -> Result<(), Box<dyn std::error::Error>>
    {
        let (_directory, path, snapshot, genesis, profile) = provisioned()?;
        let registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
        Connection::open(&path)?.execute("DELETE FROM deployment_trust_audit", [])?;
        assert_eq!(
            registry
                .verify_current_epf1s(&[request(&snapshot, &profile)], at(TEST_NOW))
                .err(),
            Some(TrustPolicyRegistryErrorV1::CorruptState)
        );
        Ok(())
    }

    #[test]
    fn a_time_before_the_unix_epoch_is_unavailable() {
        assert_eq!(utc_seconds(UNIX_EPOCH), Ok(0));
        assert_eq!(
            utc_seconds(UNIX_EPOCH - std::time::Duration::from_secs(1)),
            Err(TrustPolicyRegistryErrorV1::TrustedTimeUnavailable)
        );
    }

    #[test]
    fn an_operator_advance_follows_the_clock_rule_and_is_audited(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, _) = provisioned()?;
        let expiry = readable_expiry(&snapshot)?;
        let mark = i64::try_from(TEST_NOW)?;
        let mut revoking = successor_of(&snapshot, &genesis);
        revoking
            .revoked_key_ids
            .push(snapshot.trust_roots[0].key_id.clone());
        let successor = signed(revoking)?;
        let mut registry =
            DeploymentTrustPolicyRegistryV1::open_current(&path, air_gapped(&snapshot, &genesis))?;
        assert_eq!(
            registry.advance_at(&successor, expiry - MARGIN + 1),
            Err(TrustPolicyRegistryErrorV1::Expired)
        );
        assert_eq!(stored_row(&path)?, (1, 0));
        assert_eq!(registry.advance_at(&genesis, TEST_NOW), Ok(1));
        assert_eq!(stored_row(&path)?, (1, mark));
        assert_eq!(
            registry.advance_at(&successor, TEST_NOW - 1),
            Err(TrustPolicyRegistryErrorV1::TrustedTimeRegressed)
        );
        assert_eq!(stored_row(&path)?, (1, mark));
        assert_eq!(registry.advance_at(&successor, TEST_NOW + 1), Ok(2));
        assert_eq!(stored_row(&path)?, (2, mark + 1));
        assert_eq!(
            registry.advance_at(&genesis, TEST_NOW + 1),
            Err(TrustPolicyRegistryErrorV1::StaleSnapshot)
        );
        let actions: String = Connection::open(&path)?.query_row(
            "SELECT group_concat(action) FROM
             (SELECT action FROM deployment_trust_audit ORDER BY sequence)",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(
            actions,
            "operator-genesis,operator-resubmit,operator-successor"
        );
        Ok(())
    }

    #[test]
    fn an_operator_advance_that_cannot_be_recorded_changes_nothing(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for (denied, successor) in [
            ("INSERT ON deployment_trust_audit", false),
            ("UPDATE OF utc_high_water ON deployment_trust_state", true),
        ] {
            let (_directory, path, snapshot, genesis, _) = provisioned()?;
            let mut registry = DeploymentTrustPolicyRegistryV1::open_current(
                &path,
                air_gapped(&snapshot, &genesis),
            )?;
            Connection::open(&path)?.execute_batch(&format!(
                "CREATE TRIGGER deny BEFORE {denied} BEGIN SELECT RAISE(ABORT, 'denied'); END;"
            ))?;
            let tps1 = if successor {
                signed(successor_of(&snapshot, &genesis))?
            } else {
                genesis
            };
            assert_eq!(
                registry.advance_at(&tps1, TEST_NOW),
                Err(TrustPolicyRegistryErrorV1::StorageUnavailable)
            );
            assert_eq!(stored_row(&path)?, (1, 0));
        }
        Ok(())
    }

    fn entries(directory: &Path) -> std::io::Result<Vec<std::ffi::OsString>> {
        std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    #[test]
    fn genesis_follows_the_clock_rule_and_starts_the_air_gapped_mark(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let expiry = readable_expiry(&snapshot)?;
        for (anchor, last, mark) in [
            (release(&snapshot, &genesis), expiry, 0),
            (
                air_gapped(&snapshot, &genesis),
                expiry - MARGIN,
                i64::try_from(expiry - MARGIN)?,
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("trust.db");
            assert_eq!(
                DeploymentTrustPolicyRegistryV1::provision_at(&path, &anchor, &genesis, last + 1),
                Err(TrustPolicyRegistryErrorV1::Expired)
            );
            assert!(entries(directory.path())?.is_empty());
            DeploymentTrustPolicyRegistryV1::provision_at(&path, &anchor, &genesis, last)?;
            assert_eq!(entries(directory.path())?, ["trust.db"]);
            // The file format versions of a `WAL` database.
            assert_eq!(std::fs::read(&path)?[18..20], [2, 2]);
            assert_eq!(stored_row(&path)?, (1, mark));
        }
        Ok(())
    }

    #[test]
    fn a_genesis_the_wall_clock_has_passed_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let mut snapshot = fixture_snapshot()?;
        "2000-01-01T00:00:00Z".clone_into(&mut snapshot.offline_valid_through);
        let genesis = signed(snapshot.clone())?;
        let directory = tempfile::tempdir()?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &directory.path().join("trust.db"),
                &release(&snapshot, &genesis),
                &genesis
            ),
            Err(TrustPolicyRegistryErrorV1::Expired)
        );
        assert!(entries(directory.path())?.is_empty());
        Ok(())
    }

    #[test]
    fn an_existing_entry_or_leftover_journal_is_refused_unchanged(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        for (name, expected) in [
            ("trust.db", TrustPolicyRegistryErrorV1::AlreadyProvisioned),
            ("trust.db-wal", TrustPolicyRegistryErrorV1::LeftoverJournal),
            (
                "trust.db-journal",
                TrustPolicyRegistryErrorV1::LeftoverJournal,
            ),
        ] {
            let directory = tempfile::tempdir()?;
            std::fs::write(directory.path().join(name), b"kept")?;
            assert_eq!(
                DeploymentTrustPolicyRegistryV1::provision_explicit(
                    &directory.path().join("trust.db"),
                    &release(&snapshot, &genesis),
                    &genesis
                ),
                Err(expected),
                "{name}"
            );
            assert_eq!(std::fs::read(directory.path().join(name))?, b"kept");
            assert_eq!(entries(directory.path())?, [name]);
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        std::os::unix::fs::symlink(directory.path().join("absent"), &path)?;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_explicit(
                &path,
                &release(&snapshot, &genesis),
                &genesis
            ),
            Err(TrustPolicyRegistryErrorV1::AlreadyProvisioned)
        );
        assert_eq!(entries(directory.path())?, ["trust.db"]);
        Ok(())
    }

    #[test]
    fn an_existing_store_is_reported_before_a_passed_genesis(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, path, snapshot, genesis, _) = provisioned()?;
        let original = std::fs::read(&path)?;
        let passed = readable_expiry(&snapshot)? + 1;
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::provision_at(
                &path,
                &release(&snapshot, &genesis),
                &genesis,
                passed
            ),
            Err(TrustPolicyRegistryErrorV1::AlreadyProvisioned)
        );
        assert_eq!(std::fs::read(&path)?, original);
        Ok(())
    }

    #[test]
    fn a_failed_write_leaves_no_store() -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = fixture_snapshot()?;
        let genesis = signed(snapshot.clone())?;
        let anchor = release(&snapshot, &genesis);
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        // The transaction fails on its audit record, after the state row.
        let failed = publish_new_state(&path, |staged| {
            Connection::open(staged)
                .and_then(|connection| {
                    connection.execute_batch("CREATE TABLE deployment_trust_audit (other INTEGER)")
                })
                .map_err(storage_unavailable)?;
            write_genesis(staged, &anchor, &genesis, &raw_digest(&genesis), 0)
        });
        assert_eq!(failed, Err(TrustPolicyRegistryErrorV1::StorageUnavailable));
        assert!(entries(directory.path())?.is_empty());
        // Side files of the unfinished store go with it.
        let failed = publish_new_state(&path, |staged| {
            for suffix in ["-wal", "-shm"] {
                let mut name = staged.as_os_str().to_owned();
                name.push(suffix);
                std::fs::write(name, b"partial").map_err(storage_unavailable)?;
            }
            Err(TrustPolicyRegistryErrorV1::CorruptState)
        });
        assert_eq!(failed, Err(TrustPolicyRegistryErrorV1::CorruptState));
        assert!(entries(directory.path())?.is_empty());
        let unlinkable = publish_new_state(&path, |staged| {
            std::fs::remove_file(staged).map_err(storage_unavailable)
        });
        assert_eq!(
            unlinkable,
            Err(TrustPolicyRegistryErrorV1::StorageUnavailable)
        );
        assert!(entries(directory.path())?.is_empty());
        Ok(())
    }

    #[test]
    fn a_file_that_appears_while_provisioning_is_kept() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trust.db");
        let raced = publish_new_state(&path, |_| {
            std::fs::write(&path, b"other").map_err(storage_unavailable)
        });
        assert_eq!(raced, Err(TrustPolicyRegistryErrorV1::AlreadyProvisioned));
        assert_eq!(std::fs::read(&path)?, b"other");
        assert_eq!(entries(directory.path())?, ["trust.db"]);
        Ok(())
    }
}

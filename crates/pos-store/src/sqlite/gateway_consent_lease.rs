#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L2-L6: the Gateway consent lease, its store generation and fence.
//!
//! In profile composition exactly one Gateway process per store holds a
//! [`GatewayConsentLeaseV1`]. The lease is two calls of the one composition
//! module, [`crate::owner_store_composition`], which owns ADR-137 L4 steps 1
//! to 5 (ADR-137 Amendment 1, change C):
//!
//! - **L3, before the open (L4 step 3).** [`acquire_gateway_consent_lease`]
//!   takes the coordination key from the root guard's pre-screen by
//!   reference, opens the existing
//!   `gateway-consent-lease.v1.<dev016x>.<ino016x>.lock` entry of the ADR-123
//!   coordination child of the pre-screened directory and takes
//!   `flock(LOCK_EX | LOCK_NB)` on it. Contention returns
//!   [`GatewayConsentLeaseErrorV1::LeaseHeld`]; a missing or unsafe child or
//!   entry returns [`GatewayConsentLeaseErrorV1::LeaseUnavailable`]. Nothing
//!   here creates either (ADR-123 §3a installation does), derives a key from
//!   the path or compares a second key: the qualified constructor checks the
//!   proven identity once (L4 step 5).
//! - **L5, after a successful L4 step 5.** The composition commits the new
//!   generation inside the qualified store's guarded `BEGIN IMMEDIATE`, under
//!   admission and the interlock, through a crate-internal call that takes
//!   that already-open transaction instead of beginning its own.
//!
//! [`GatewayConsentLeaseErrorV1::LeaseIdentityMismatch`] is not an acquisition
//! error: the composition returns it after the constructor's proven-disposal
//! `IdentityMismatch` (ADR-137 I8 as amended).
//! [`require_current_consent_lease_generation`] is the L6 store fence that
//! every guarded transaction runs first.
//!
//! Everything here stays test-support gated until owner activation (#1438).
//!
//! A writable open creates and validates the table; the qualified owner-store
//! open validates it without creating it, so a store without it fails closed.

use std::cmp::Ordering;
use std::fmt;
use std::num::NonZeroU64;

use pos_consent_lease_generation::committed_lease_generation;
use pos_core::{ConsentLeaseGenerationV1, CoreError};
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use rusqlite::Connection;
use rustix::fd::OwnedFd;
use rustix::fs::{self, FlockOperation, Mode, OFlags};
use rustix::io::{self, Errno};

use super::owner_store_binding::ProtectedStoreFileBindingV1;
use super::{sqlite_schema_ddl, SqliteSchemaColumn, SqliteSchemaTable, SqliteStore};
use crate::owner_store_interlock::{
    check_regular, open_coordination_directory, reserved_names, verify_lock_entry,
    CheckedNamespace, OBSERVE, RESOLVE,
};
use crate::owner_store_pre_screen::OwnerStorePreScreenV1;

/// The L5 singleton table that holds the lease generation.
///
/// ADR-137 declares it `STRICT`. The shared DDL builder cannot emit that
/// keyword, so every column carries the equivalent `typeof` check instead.
const GATEWAY_CONSENT_LEASE_SCHEMA_TABLES: &[SqliteSchemaTable] = &[SqliteSchemaTable {
    name: "gateway_consent_lease",
    columns_query: "PRAGMA table_info(gateway_consent_lease)",
    columns: &[
        SqliteSchemaColumn {
            name: "singleton",
            kind: "INTEGER",
            not_null: true,
            primary_key: true,
        },
        SqliteSchemaColumn {
            name: "format_version",
            kind: "INTEGER",
            not_null: true,
            primary_key: false,
        },
        SqliteSchemaColumn {
            name: "generation",
            kind: "INTEGER",
            not_null: true,
            primary_key: false,
        },
        SqliteSchemaColumn {
            name: "lease_instance",
            kind: "BLOB",
            not_null: true,
            primary_key: false,
        },
    ],
    constraints: &[
        "CHECK (typeof(singleton) = 'integer')",
        "CHECK (singleton = 1)",
        "CHECK (typeof(format_version) = 'integer')",
        "CHECK (format_version = 2)",
        "CHECK (typeof(generation) = 'integer')",
        "CHECK (generation >= 1)",
        "CHECK (typeof(lease_instance) = 'blob')",
        "CHECK (length(lease_instance) = 16)",
    ],
}];

/// Reads the stored generation as one integer.
///
/// `0` means no row, `-1` means anything other than exactly one valid row, and
/// a positive value is the valid row's generation.
const READ_GENERATION_SQL: &str = "SELECT CASE
        WHEN count(*) = 0 THEN 0
        WHEN count(*) = 1
            AND sum(typeof(singleton) = 'integer' AND singleton = 1
                AND typeof(format_version) = 'integer' AND format_version = 2
                AND typeof(generation) = 'integer' AND generation >= 1
                AND typeof(lease_instance) = 'blob' AND length(lease_instance) = 16) = 1
        THEN max(generation)
        ELSE -1
     END
     FROM gateway_consent_lease";

/// Stores the next generation in the singleton row with a fresh random
/// instance value, and returns that value.
const WRITE_GENERATION_SQL: &str = "INSERT INTO gateway_consent_lease
        (singleton, format_version, generation, lease_instance)
     VALUES (1, 2, ?1, randomblob(16))
     ON CONFLICT (singleton) DO UPDATE
        SET generation = excluded.generation, lease_instance = excluded.lease_instance
     RETURNING lease_instance";

/// Reads the instance value of the singleton row.
const READ_INSTANCE_SQL: &str = "SELECT lease_instance FROM gateway_consent_lease";

/// Whether the ADR-137 I6 consent revocation journal holds no row.
const JOURNAL_EMPTY_SQL: &str = "SELECT NOT EXISTS (SELECT 1 FROM consent_revocation_journal)";

const LOCK_FLAGS: OFlags = OFlags::RDWR
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// Why acquiring or fencing the Gateway consent lease refused.
///
/// Every variant fails closed and carries no path or OS diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayConsentLeaseErrorV1 {
    /// The coordination child or the lease entry is missing or unsafe.
    LeaseUnavailable,
    /// Another process holds the lease.
    LeaseHeld,
    /// The ADR-137 L4 step-5 result of a lease holder: the qualified
    /// constructor proved an identity other than the pre-screen key and
    /// disposed of its connection; the lease and the mode lock were released.
    LeaseIdentityMismatch,
    /// No generation row exists although the consent journal has rows.
    LeaseStateMissing,
    /// The generation row or its table is not exactly one valid row.
    LeaseStateCorrupt,
    /// The generation cannot be incremented.
    GenerationExhausted,
    /// The stored generation differs from the caller's.
    LeaseFenced,
    /// The caller holds no store transaction for the fence read.
    NotInTransaction,
    /// The store transaction or the journal read failed.
    StoreUnreadable,
}

impl fmt::Display for GatewayConsentLeaseErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LeaseUnavailable => "gateway consent lease unavailable",
            Self::LeaseHeld => "gateway consent lease held",
            Self::LeaseIdentityMismatch => "gateway consent lease identity mismatch",
            Self::LeaseStateMissing => "gateway consent lease state missing",
            Self::LeaseStateCorrupt => "gateway consent lease state corrupt",
            Self::GenerationExhausted => "gateway consent lease generation exhausted",
            Self::LeaseFenced => "gateway consent lease fenced",
            Self::NotInTransaction => "gateway consent lease fence needs a transaction",
            Self::StoreUnreadable => "gateway consent lease store unreadable",
        })
    }
}

impl std::error::Error for GatewayConsentLeaseErrorV1 {}

impl From<rusqlite::Error> for GatewayConsentLeaseErrorV1 {
    fn from(_: rusqlite::Error) -> Self {
        Self::StoreUnreadable
    }
}

/// The held Gateway consent lease lock (ADR-137 L3).
///
/// Dropping it releases the OS lock, so the composition root's guard retains
/// it and, after a successful open or on quarantine, moves it into the
/// process-lifetime retirement slot. It conveys no authority by itself.
#[must_use = "retain the lease for the process lifetime"]
#[derive(Debug)]
pub struct GatewayConsentLeaseV1 {
    store_file_id: SubjectStoreFileIdV1,
    _lock: OwnedFd,
}

impl GatewayConsentLeaseV1 {
    /// The pre-screen key that names this lease's entry (ADR-137 L2).
    #[must_use]
    pub const fn store_file_id(&self) -> SubjectStoreFileIdV1 {
        self.store_file_id
    }
}

/// Take the Gateway consent lease lock keyed on the root guard's pre-screen
/// (ADR-137 L3, L4 step 3).
///
/// The attempt never waits and commits nothing: the generation is L5, after
/// the qualified open.
///
/// # Errors
/// Returns [`GatewayConsentLeaseErrorV1::LeaseHeld`] on contention and
/// [`GatewayConsentLeaseErrorV1::LeaseUnavailable`] for a missing or unsafe
/// child or entry.
pub fn acquire_gateway_consent_lease(
    pre_screen: &OwnerStorePreScreenV1,
) -> Result<GatewayConsentLeaseV1, GatewayConsentLeaseErrorV1> {
    lock_lease(pre_screen.namespace())
        .map(|lock| GatewayConsentLeaseV1 {
            store_file_id: pre_screen.key(),
            _lock: lock,
        })
        .map_err(classify)
}

/// Commit the next lease generation inside the qualified store's guarded
/// `BEGIN IMMEDIATE` (ADR-137 L5).
///
/// The held `_lease` and the guarded binding are the only way in, so the
/// generation is written only by a lease holder whose qualified open proved
/// the key. An `Err` rolls the guarded transaction back.
pub(crate) fn commit_gateway_consent_lease_generation(
    _lease: &GatewayConsentLeaseV1,
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<ConsentLeaseGenerationV1, GatewayConsentLeaseErrorV1> {
    next_generation(&binding.store().conn)
}

/// Require that the store still holds the generation `expected` (ADR-137 L6).
///
/// Call it first inside the guarded transaction, which is a `BEGIN IMMEDIATE`
/// for a write and a read-snapshot transaction for a read, so the generation
/// is read in the same snapshot as the data it guards. It reads only.
///
/// # Errors
/// Returns [`GatewayConsentLeaseErrorV1::NotInTransaction`] in autocommit
/// mode, and [`GatewayConsentLeaseErrorV1::LeaseFenced`] when the stored
/// generation differs, the row is missing or corrupt, or the read fails. The
/// caller then moves its authority to `Quarantined` (L8).
pub fn require_current_consent_lease_generation(
    conn: &Connection,
    expected: ConsentLeaseGenerationV1,
) -> Result<(), GatewayConsentLeaseErrorV1> {
    if conn.is_autocommit() {
        return Err(GatewayConsentLeaseErrorV1::NotInTransaction);
    }
    read_generation(conn)
        .and_then(|stored| read_instance(conn).map(|instance| (stored, instance)))
        .map_err(|_| GatewayConsentLeaseErrorV1::LeaseFenced)
        .and_then(|(stored, instance)| {
            if u64::try_from(stored).is_ok_and(|stored| expected.is_record(stored, instance)) {
                Ok(())
            } else {
                Err(GatewayConsentLeaseErrorV1::LeaseFenced)
            }
        })
}

/// Map a lock-step failure: only the `flock` step reports contention.
fn classify(error: Errno) -> GatewayConsentLeaseErrorV1 {
    if error == Errno::WOULDBLOCK {
        GatewayConsentLeaseErrorV1::LeaseHeld
    } else {
        GatewayConsentLeaseErrorV1::LeaseUnavailable
    }
}

/// Open the existing lease entry of the coordination child and lock it.
///
/// The entry is first inspected through an `O_PATH | O_NOFOLLOW` handle, which
/// must be a private singly linked regular file, so an unsafe entry refuses as
/// unavailable even when another process holds its lock. It is then locked
/// and verified to be the same object that is still the entry of that name,
/// so a swapped entry refuses. A missing child or entry refuses; nothing is
/// created or unlinked.
fn lock_lease(namespace: &CheckedNamespace) -> io::Result<OwnedFd> {
    open_coordination_directory(&namespace.directory).and_then(|child| {
        let [_, name, _] = reserved_names(&namespace.main.stat);
        fs::openat2(&child, &name, OBSERVE, Mode::empty(), RESOLVE)
            .and_then(|inspected| check_regular(&inspected))
            .and_then(|_| fs::openat2(&child, &name, LOCK_FLAGS, Mode::empty(), RESOLVE))
            .and_then(|descriptor| {
                fs::flock(&descriptor, FlockOperation::NonBlockingLockExclusive)
                    .and_then(|()| verify_lock_entry(&child, &name, &descriptor))
                    .map(|()| descriptor)
            })
    })
}

/// Read the stored generation code of [`READ_GENERATION_SQL`].
fn read_generation(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(READ_GENERATION_SQL, [], |row| row.get::<_, i64>(0))
}

/// Read the stored instance value of [`READ_INSTANCE_SQL`].
fn read_instance(conn: &Connection) -> rusqlite::Result<[u8; 16]> {
    conn.query_row(READ_INSTANCE_SQL, [], |row| row.get::<_, [u8; 16]>(0))
}

/// Decide and store the next generation inside the open transaction.
fn next_generation(
    conn: &Connection,
) -> Result<ConsentLeaseGenerationV1, GatewayConsentLeaseErrorV1> {
    read_generation(conn)
        .map_err(|_| GatewayConsentLeaseErrorV1::LeaseStateCorrupt)
        .and_then(|stored| match stored.cmp(&0) {
            Ordering::Less => Err(GatewayConsentLeaseErrorV1::LeaseStateCorrupt),
            Ordering::Equal => journal_is_empty(conn).and_then(|empty| {
                if empty {
                    Ok(stored)
                } else {
                    Err(GatewayConsentLeaseErrorV1::LeaseStateMissing)
                }
            }),
            Ordering::Greater => Ok(stored),
        })
        .and_then(|stored| {
            stored
                .checked_add(1)
                .ok_or(GatewayConsentLeaseErrorV1::GenerationExhausted)
                .map(|next| (stored, next))
        })
        .and_then(|(stored, next)| {
            conn.query_row(WRITE_GENERATION_SQL, [next], |row| {
                row.get::<_, [u8; 16]>(0)
            })
            .map_err(GatewayConsentLeaseErrorV1::from)
            .map(|instance| {
                // `stored` is never negative here, so this equals `next`.
                committed_lease_generation(
                    NonZeroU64::MIN.saturating_add(stored.unsigned_abs()),
                    instance,
                )
            })
        })
}

fn journal_is_empty(conn: &Connection) -> Result<bool, GatewayConsentLeaseErrorV1> {
    conn.query_row(JOURNAL_EMPTY_SQL, [], |row| row.get::<_, bool>(0))
        .map_err(GatewayConsentLeaseErrorV1::from)
}

impl SqliteStore {
    /// Create the L5 table on a writable open, then validate its exact shape.
    pub(super) fn prepare_gateway_consent_lease_schema(&self) -> Result<(), CoreError> {
        self.conn
            .execute_batch(&sqlite_schema_ddl(GATEWAY_CONSENT_LEASE_SCHEMA_TABLES))
            .map_err(Self::into_storage_error)
            .and_then(|()| self.validate_gateway_consent_lease_schema())
    }

    /// Validate the L5 table's exact shape without creating it.
    pub(super) fn validate_gateway_consent_lease_schema(&self) -> Result<(), CoreError> {
        GATEWAY_CONSENT_LEASE_SCHEMA_TABLES
            .iter()
            .try_for_each(|table| self.validate_sqlite_schema_table(table))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

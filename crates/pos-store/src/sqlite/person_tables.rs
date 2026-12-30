//! The tables that hold nothing of a person at launch, which a served host
//! never writes.
//!
//! The test of this module lists every table and column of the store, so a new
//! one has to be classed: sealed under a person key, clear by decision, the
//! host's own, or not written for a person.

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

/// The families of tables that a served host doesn't write.
const UNUSED_PREFIXES: [&str; 7] = [
    "adapter_recording_",
    "artifact_registration",
    "fork_publication_",
    "geographic_cell_admission_",
    "imported_fork_",
    "local_cut_",
    "recipient_",
];

/// The further tables that a served host doesn't write.
const UNUSED_NAMES: [&str; 5] = [
    "subject_data_append_receipts",
    "subject_key_deletion_receipts",
    "subject_key_staging",
    "world_dependency_branches",
    "world_key_evidence",
];

pub(super) fn is_unused(table: &str) -> bool {
    UNUSED_NAMES.contains(&table)
        || UNUSED_PREFIXES
            .iter()
            .any(|prefix| table.starts_with(prefix))
}

/// The authorizer of a served host's connection: it denies `INSERT` and
/// `UPDATE` on an unused table of the database `main`.
///
/// Other databases stay writable, because `VACUUM` copies every table into a
/// temporary one.
pub(super) fn refuse_unused_writes(request: AuthContext<'_>) -> Authorization {
    let (AuthAction::Insert { table_name } | AuthAction::Update { table_name, .. }) =
        request.action
    else {
        return Authorization::Allow;
    };
    if request.database_name == Some("main") && is_unused(table_name) {
        Authorization::Deny
    } else {
        Authorization::Allow
    }
}

// The schema that the tests read is the Linux one.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(target_os = "linux")]
mod tests;

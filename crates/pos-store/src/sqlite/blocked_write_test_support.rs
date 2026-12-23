//! Commit another connection's change between a store's checks and its write.
//!
//! The other connection holds the writer lock with the change staged, so the
//! store's pre-transaction reads see the old state. The store's busy handler
//! commits it at the first blocked write, which then proceeds.

use std::cell::RefCell;

use rusqlite::Connection;

use super::SqliteStore;

thread_local! {
    static HELD_WRITER: RefCell<Option<Connection>> = const { RefCell::new(None) };
}

fn commit_held_writer(_attempts: i32) -> bool {
    HELD_WRITER
        .with(RefCell::take)
        .is_some_and(|writer| writer.execute_batch("COMMIT").is_ok())
}

/// Stage `change` on the file at `path`, to commit at `store`'s next write.
pub(super) fn commit_at_next_write(
    store: &mut SqliteStore,
    path: &str,
    change: &str,
) -> rusqlite::Result<()> {
    let writer = Connection::open(path)?;
    writer.execute_batch(&format!("BEGIN IMMEDIATE; {change}"))?;
    store.conn.busy_handler(Some(commit_held_writer))?;
    HELD_WRITER.with(|held| held.replace(Some(writer)));
    Ok(())
}

/// A change that leaves every store table as it was.
pub(super) const UNRELATED_CHANGE: &str = "CREATE TABLE unrelated_writer (value INTEGER)";

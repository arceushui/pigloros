//! Throwaway per-statement cost counters. Never merged.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use rusqlite::trace::{TraceEvent, TraceEventCodes};
use rusqlite::{Connection, StatementStatus};

/// What one statement text has cost since the last [`take`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Stat {
    pub runs: u64,
    pub nanos: u64,
    pub vm_steps: u64,
    pub fullscan_steps: u64,
    pub sorts: u64,
    pub autoindex: u64,
}

#[derive(Default)]
struct State {
    open: HashMap<String, (Instant, [i32; 4])>,
    stats: HashMap<String, Stat>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

fn counters(statement: &rusqlite::trace::StmtRef<'_>) -> [i32; 4] {
    [
        statement.get_status(StatementStatus::VmStep),
        statement.get_status(StatementStatus::FullscanStep),
        statement.get_status(StatementStatus::Sort),
        statement.get_status(StatementStatus::AutoIndex),
    ]
}

fn trace(event: TraceEvent<'_>) {
    let Ok(mut state) = STATE.lock() else {
        return;
    };
    match event {
        TraceEvent::Stmt(statement, text) => {
            if !text.starts_with("--") {
                let sql = statement.sql().into_owned();
                state
                    .open
                    .insert(sql, (Instant::now(), counters(&statement)));
            }
        }
        TraceEvent::Profile(statement, _) => {
            let sql = statement.sql().into_owned();
            let Some((started, before)) = state.open.remove(&sql) else {
                return;
            };
            let after = counters(&statement);
            let delta = |i: usize| u64::from(after[i].wrapping_sub(before[i]) as u32);
            let stat = state.stats.entry(sql).or_default();
            stat.runs += 1;
            stat.nanos += u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            stat.vm_steps += delta(0);
            stat.fullscan_steps += delta(1);
            stat.sorts += delta(2);
            stat.autoindex += delta(3);
        }
        _ => {}
    }
}

pub(crate) fn install(connection: &mut Connection) {
    let mask = TraceEventCodes::SQLITE_TRACE_STMT | TraceEventCodes::SQLITE_TRACE_PROFILE;
    if let Err(error) = connection.trace_v2(mask, Some(trace)) {
        panic!("trace: {error}");
    }
}

/// Every statement's cost since the last call, keyed by its text.
#[must_use]
pub fn take() -> Vec<(String, Stat)> {
    STATE
        .lock()
        .map_or_else(|_| Vec::new(), |mut state| state.stats.drain().collect())
}

//! Durable, `flock`-locked local daily spend ledger for BYO hosted authoring.
//!
//! Reserves worst-case pre-call cost atomically before opening any outbound
//! socket and reconciles actual usage on completion. Survives helper restarts
//! and client disconnects without resetting spend, and fails closed on corrupt
//! files, oversized files, or backwards UTC date regression.

use std::{
    fs,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use rustix::fs::{flock, fstat, openat, FileType, FlockOperation, Mode, OFlags, CWD};
use serde::{Deserialize, Serialize};

use super::AuthoringError;

/// Maximum byte size accepted for `authoring-spend-ledger.json` (64 KiB).
pub(crate) const MAX_LEDGER_BYTES: usize = 65_536;

const LEDGER_SCHEMA_VERSION: u32 = 1;
const LOCK_FILE_NAME: &str = "authoring-spend-ledger.lock";
const LEDGER_FILE_NAME: &str = "authoring-spend-ledger.json";
const TEMP_FILE_NAME: &str = "authoring-spend-ledger.json.tmp";
const TOKENS_PER_MILLION: u128 = 1_000_000;

/// On-disk state persisted in `authoring-spend-ledger.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpendLedgerState {
    pub(crate) schema_version: u32,
    pub(crate) utc_day: String,
    pub(crate) spent_usd_micros: u64,
    pub(crate) reserved_usd_micros: u64,
}

/// Token representing one durable pre-call worst-case spend reservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpendReservation {
    pub(crate) utc_day: String,
    pub(crate) reserved_usd_micros: u64,
}

/// File-locked daily spend ledger rooted in a private `0700` data directory.
#[derive(Clone, Debug)]
pub(crate) struct SpendLedger {
    dir: PathBuf,
}

impl SpendLedger {
    pub(crate) fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Compute the conservative worst-case pre-call cost in USD micros using a
    /// 1-token-per-byte upper bound over the full serialized outbound prompt
    /// plus `max_output_tokens`, rounded up so micro-costs never undercount.
    ///
    /// # Errors
    /// Returns `spend-overflow` if the arithmetic exceeds `u64::MAX`.
    pub(crate) fn worst_case_cost_usd_micros(
        serialized_prompt_bytes: usize,
        max_output_tokens: u32,
        input_price_per_million: u64,
        output_price_per_million: u64,
    ) -> Result<u64, AuthoringError> {
        let input_cost = ceil_per_million(
            u64::try_from(serialized_prompt_bytes).unwrap_or(u64::MAX),
            input_price_per_million,
        )?;
        let output_cost = ceil_per_million(u64::from(max_output_tokens), output_price_per_million)?;
        input_cost.checked_add(output_cost).ok_or_else(|| {
            AuthoringError::new("spend-overflow", "worst-case spend calculation overflowed")
        })
    }

    /// Atomically reserve `worst_case_micros` against `daily_cap_micros` for
    /// `today_utc` (`YYYY-MM-DD`).
    ///
    /// # Errors
    /// Returns `invalid-utc-day`, `ledger-corrupt`, `ledger-clock-regression`,
    /// or `daily-spend-cap-exceeded`.
    pub(crate) fn reserve(
        &self,
        today_utc: &str,
        worst_case_micros: u64,
        daily_cap_micros: u64,
    ) -> Result<SpendReservation, AuthoringError> {
        validate_utc_day(today_utc)?;
        self.with_locked_state(|mut state| {
            let current = match state.take() {
                Some(existing) => advance_day(existing, today_utc)?,
                None => SpendLedgerState {
                    schema_version: LEDGER_SCHEMA_VERSION,
                    utc_day: today_utc.to_owned(),
                    spent_usd_micros: 0,
                    reserved_usd_micros: 0,
                },
            };
            let committed = current
                .spent_usd_micros
                .checked_add(current.reserved_usd_micros)
                .and_then(|total| total.checked_add(worst_case_micros));
            let Some(new_total) = committed else {
                return Err(AuthoringError::new(
                    "daily-spend-cap-exceeded",
                    "daily spend reservation exceeds arithmetic limit",
                ));
            };
            if new_total > daily_cap_micros {
                return Err(AuthoringError::new(
                    "daily-spend-cap-exceeded",
                    format!(
                        "worst-case spend {new_total} micros exceeds daily cap {daily_cap_micros} micros"
                    ),
                ));
            }
            let updated = SpendLedgerState {
                reserved_usd_micros: current.reserved_usd_micros + worst_case_micros,
                ..current
            };
            Ok((
                updated,
                SpendReservation {
                    utc_day: today_utc.to_owned(),
                    reserved_usd_micros: worst_case_micros,
                },
            ))
        })
    }

    /// Reconcile a prior reservation with actual completed spend in USD micros.
    ///
    /// # Errors
    /// Returns `ledger-corrupt` or `ledger-clock-regression` if the on-disk
    /// ledger cannot be safely updated.
    pub(crate) fn reconcile(
        &self,
        reservation: &SpendReservation,
        actual_usd_micros: u64,
    ) -> Result<SpendLedgerState, AuthoringError> {
        validate_utc_day(&reservation.utc_day)?;
        self.with_locked_state(|state| {
            let Some(existing) = state else {
                return Err(AuthoringError::new(
                    "ledger-corrupt",
                    "cannot reconcile reservation against missing spend ledger",
                ));
            };
            if existing.utc_day != reservation.utc_day {
                return Err(AuthoringError::new(
                    "ledger-clock-regression",
                    "spend ledger UTC day no longer matches active reservation",
                ));
            }
            let new_reserved = existing
                .reserved_usd_micros
                .saturating_sub(reservation.reserved_usd_micros);
            let new_spent = existing.spent_usd_micros.saturating_add(actual_usd_micros);
            let updated = SpendLedgerState {
                reserved_usd_micros: new_reserved,
                spent_usd_micros: new_spent,
                ..existing
            };
            Ok((updated.clone(), updated))
        })
    }

    /// Inspect the current persisted ledger state under the exclusive lock.
    ///
    /// # Errors
    /// Returns `ledger-corrupt` on permission, link, size, or JSON failures.
    pub(crate) fn read_state(&self) -> Result<Option<SpendLedgerState>, AuthoringError> {
        let _lock = acquire_exclusive_lock(&self.dir)?;
        read_ledger_file(&self.dir)
    }

    fn with_locked_state<T>(
        &self,
        update: impl FnOnce(Option<SpendLedgerState>) -> Result<(SpendLedgerState, T), AuthoringError>,
    ) -> Result<T, AuthoringError> {
        let _lock = acquire_exclusive_lock(&self.dir)?;
        let current = read_ledger_file(&self.dir)?;
        let (next, output) = update(current)?;
        write_ledger_atomic(&self.dir, &next)?;
        Ok(output)
    }
}

fn ceil_per_million(units: u64, price_per_million: u64) -> Result<u64, AuthoringError> {
    let product = u128::from(units) * u128::from(price_per_million);
    let rounded = (product + (TOKENS_PER_MILLION - 1)) / TOKENS_PER_MILLION;
    u64::try_from(rounded)
        .map_err(|_| AuthoringError::new("spend-overflow", "spend cost exceeds u64 range"))
}

fn validate_utc_day(day: &str) -> Result<(), AuthoringError> {
    let bytes = day.as_bytes();
    let valid_shape = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit);
    if !valid_shape {
        return Err(AuthoringError::new(
            "invalid-utc-day",
            format!("UTC day must use YYYY-MM-DD format: {day}"),
        ));
    }
    let month: u32 = day[5..7].parse().unwrap_or(0);
    let dom: u32 = day[8..10].parse().unwrap_or(0);
    if !(1..=12).contains(&month) || !(1..=31).contains(&dom) {
        return Err(AuthoringError::new(
            "invalid-utc-day",
            format!("UTC day has out-of-range month or day: {day}"),
        ));
    }
    Ok(())
}

fn advance_day(
    existing: SpendLedgerState,
    today_utc: &str,
) -> Result<SpendLedgerState, AuthoringError> {
    if today_utc < existing.utc_day.as_str() {
        return Err(AuthoringError::new(
            "ledger-clock-regression",
            format!(
                "refusing backwards UTC clock jump from {} to {today_utc}",
                existing.utc_day
            ),
        ));
    }
    if today_utc > existing.utc_day.as_str() {
        return Ok(SpendLedgerState {
            schema_version: LEDGER_SCHEMA_VERSION,
            utc_day: today_utc.to_owned(),
            spent_usd_micros: 0,
            reserved_usd_micros: 0,
        });
    }
    Ok(existing)
}

#[cfg(unix)]
fn ledger_io_err(error: impl std::fmt::Display) -> AuthoringError {
    AuthoringError::new("ledger-corrupt", format!("spend ledger I/O error: {error}"))
}

#[cfg(unix)]
fn open_private_dir(dir: &Path) -> Result<fs::File, AuthoringError> {
    let uid = rustix::process::getuid().as_raw();
    let flags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    let fd = openat(CWD, dir, flags, Mode::empty()).map_err(ledger_io_err)?;
    let stat = fstat(&fd).map_err(ledger_io_err)?;
    if stat.st_uid != uid || (stat.st_mode & 0o777) != 0o700 {
        return Err(ledger_io_err(
            "spend ledger directory must be owned by current user with mode 0700",
        ));
    }
    Ok(fs::File::from(fd))
}

#[cfg(unix)]
fn acquire_exclusive_lock(dir: &Path) -> Result<fs::File, AuthoringError> {
    let dir_file = open_private_dir(dir)?;
    let uid = rustix::process::getuid().as_raw();
    let flags = OFlags::RDWR
        .union(OFlags::CREATE)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    let mode = Mode::from_raw_mode(0o600);
    let lock_fd = openat(&dir_file, LOCK_FILE_NAME, flags, mode).map_err(ledger_io_err)?;
    let stat = fstat(&lock_fd).map_err(ledger_io_err)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink > 1
        || stat.st_uid != uid
        || (stat.st_mode & 0o777) != 0o600
    {
        return Err(ledger_io_err(
            "spend ledger lock file must be a single-link regular file with mode 0600",
        ));
    }
    flock(&lock_fd, FlockOperation::LockExclusive).map_err(ledger_io_err)?;
    Ok(fs::File::from(lock_fd))
}

#[cfg(unix)]
fn read_ledger_file(dir: &Path) -> Result<Option<SpendLedgerState>, AuthoringError> {
    let dir_file = open_private_dir(dir)?;
    let uid = rustix::process::getuid().as_raw();
    let flags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::CLOEXEC);
    let file_fd = match openat(&dir_file, LEDGER_FILE_NAME, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(ledger_io_err(error)),
    };
    let stat = fstat(&file_fd).map_err(ledger_io_err)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink > 1
        || stat.st_uid != uid
        || (stat.st_mode & 0o777) != 0o600
    {
        return Err(ledger_io_err(
            "spend ledger file must be a single-link regular file with mode 0600",
        ));
    }
    let mut file = fs::File::from(file_fd);
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_LEDGER_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(ledger_io_err)?;
    if bytes.len() > MAX_LEDGER_BYTES {
        return Err(ledger_io_err(format!(
            "spend ledger exceeds maximum {MAX_LEDGER_BYTES} bytes"
        )));
    }
    let state: SpendLedgerState = serde_json::from_slice(&bytes).map_err(ledger_io_err)?;
    if state.schema_version != LEDGER_SCHEMA_VERSION {
        return Err(ledger_io_err(format!(
            "unsupported spend ledger schema_version: {}",
            state.schema_version
        )));
    }
    validate_utc_day(&state.utc_day)?;
    Ok(Some(state))
}

#[cfg(unix)]
fn write_ledger_atomic(dir: &Path, state: &SpendLedgerState) -> Result<(), AuthoringError> {
    let dir_file = open_private_dir(dir)?;
    let flags = OFlags::WRONLY
        .union(OFlags::CREATE)
        .union(OFlags::TRUNC)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    let mode = Mode::from_raw_mode(0o600);
    let temp_fd = openat(&dir_file, TEMP_FILE_NAME, flags, mode).map_err(ledger_io_err)?;
    let mut temp_file = fs::File::from(temp_fd);
    let payload = serde_json::to_vec(state).unwrap_or_default();
    temp_file.write_all(&payload).map_err(ledger_io_err)?;
    temp_file.sync_all().map_err(ledger_io_err)?;
    drop(temp_file);
    fs::rename(dir.join(TEMP_FILE_NAME), dir.join(LEDGER_FILE_NAME)).map_err(ledger_io_err)?;
    dir_file.sync_all().map_err(ledger_io_err)?;
    Ok(())
}

#[cfg(not(unix))]
fn acquire_exclusive_lock(_dir: &Path) -> Result<(), AuthoringError> {
    Err(AuthoringError::new(
        "ledger-corrupt",
        "file-locked spend ledger requires Unix",
    ))
}

#[cfg(not(unix))]
fn read_ledger_file(_dir: &Path) -> Result<Option<SpendLedgerState>, AuthoringError> {
    Err(AuthoringError::new(
        "ledger-corrupt",
        "file-locked spend ledger requires Unix",
    ))
}

#[cfg(not(unix))]
fn write_ledger_atomic(_dir: &Path, _state: &SpendLedgerState) -> Result<(), AuthoringError> {
    Err(AuthoringError::new(
        "ledger-corrupt",
        "file-locked spend ledger requires Unix",
    ))
}

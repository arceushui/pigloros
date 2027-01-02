//! The rules between the fields of one key file.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::{ResidentHolderV1, ResidentRoleV1};

use super::{
    codec, ResidentDeletionV1, ResidentHostPartV1, ResidentKeyEntryV1, ResidentLogEntryV1,
    ResidentSharedPartV1, MAX_RESIDENT_KEYS,
};
use crate::resident::{ascending, require, ResidentErrorV1};

pub(super) fn check_shared(shared: &ResidentSharedPartV1) -> Result<(), ResidentErrorV1> {
    check_keys(shared.holder, &shared.keys)
        .and_then(|()| require(shared.keys.len() <= MAX_RESIDENT_KEYS))
        .and_then(|()| {
            let numbers = (shared.dropped_through, shared.number);
            check_log(shared.holder, numbers, &shared.log)
        })
}

/// The rules of a holder's log, in a file that has dropped the entries through
/// the first of `numbers` and whose own number is the second.
pub(in crate::resident) fn check_log(
    holder: ResidentHolderV1,
    numbers: (u64, u64),
    log: &[ResidentLogEntryV1],
) -> Result<(), ResidentErrorV1> {
    let (dropped_through, number) = numbers;
    require(dropped_through < number && ascending(log.iter().map(codec::log_order)))?;
    let mut erasures = BTreeMap::new();
    for entry in log {
        check_entry(holder, numbers, entry)?;
        if let ResidentDeletionV1::Erasure {
            erasure_id, class, ..
        } = &entry.deletion
        {
            // All entries of one erasure tell the same time and class.
            let told = (entry.time, *class);
            require(*erasures.entry(*erasure_id).or_insert(told) == told)?;
        }
    }
    Ok(())
}

fn check_keys(
    holder: ResidentHolderV1,
    keys: &[ResidentKeyEntryV1],
) -> Result<(), ResidentErrorV1> {
    let inference = holder == ResidentHolderV1::Inference;
    require(
        ascending(keys.iter().map(|entry| entry.key.id()))
            && keys
                .iter()
                .all(|entry| (entry.role == ResidentRoleV1::Provenance) == inference),
    )
}

fn check_entry(
    holder: ResidentHolderV1,
    (dropped_through, number): (u64, u64),
    entry: &ResidentLogEntryV1,
) -> Result<(), ResidentErrorV1> {
    let gateway = holder == ResidentHolderV1::Gateway;
    require(dropped_through < entry.number && entry.number <= number)?;
    match &entry.deletion {
        ResidentDeletionV1::PermissionEnded { .. } => require(gateway),
        ResidentDeletionV1::RetentionEnded { key_ids, .. } => {
            require(!key_ids.is_empty() && ascending(key_ids))
        }
        ResidentDeletionV1::Erasure {
            key_ids,
            erasure_id,
            request_digest,
            ..
        } => require(
            gateway
                && ascending(key_ids)
                && pos_core::local_erasure_request_v1(*erasure_id) == Ok(*request_digest),
        ),
    }
}

pub(super) fn check_host(
    shared: &ResidentSharedPartV1,
    host: &ResidentHostPartV1,
) -> Result<(), ResidentErrorV1> {
    check_keys(shared.holder, &host.kept_out_keys)?;
    let in_copy: BTreeSet<[u8; 16]> = shared.keys.iter().map(|entry| entry.key.id()).collect();
    let kept_out: BTreeSet<[u8; 16]> = host
        .kept_out_keys
        .iter()
        .map(|entry| entry.key.id())
        .collect();
    require(
        in_copy.len() + kept_out.len() <= MAX_RESIDENT_KEYS
            && in_copy.is_disjoint(&kept_out)
            && ascending(&host.handed_out)
            && host
                .handed_out
                .iter()
                .all(|id| in_copy.contains(id) || kept_out.contains(id))
            && ascending(&host.held_keys)
            && host.held_keys.iter().all(|id| in_copy.contains(id)),
    )?;
    check_copies(shared, host)?;
    check_notes(shared, host)
}

fn check_copies(
    shared: &ResidentSharedPartV1,
    host: &ResidentHostPartV1,
) -> Result<(), ResidentErrorV1> {
    let confirmed = host.confirmed_copy;
    let lowest = confirmed.map_or(0, |note| note.number);
    require(
        lowest <= shared.number
            && ascending(
                host.begun_copies
                    .iter()
                    .map(|note| (note.number, note.digest)),
            )
            && host.begun_copies.iter().all(|note| {
                (lowest..=shared.number).contains(&note.number) && Some(*note) != confirmed
            })
            && (confirmed.is_some() || host.held_keys.is_empty())
            && host
                .receipt
                .is_none_or(|receipt| confirmed.is_some_and(|note| receipt.number <= note.number)),
    )
}

fn check_notes(
    shared: &ResidentSharedPartV1,
    host: &ResidentHostPartV1,
) -> Result<(), ResidentErrorV1> {
    let logged: BTreeSet<u64> = shared.log.iter().map(|entry| entry.number).collect();
    require(
        ascending(host.first_held.iter().map(|note| note.number))
            && host
                .first_held
                .iter()
                .all(|note| logged.contains(&note.number))
            && (shared.check_code.is_some() || !host.check_code_entered)
            && host.backup.is_some() == shared.check_code.is_some()
            && (host.backup.is_some()
                || (host.confirmed_copy.is_none() && host.begun_copies.is_empty())),
    )
}

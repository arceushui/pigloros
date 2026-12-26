//! The largest key file that starting again writes: without a backup any that
//! a reader takes, and with one only a file whose first copy can still be
//! confirmed and restored.

use super::copy::{copy, look, place, placed, with_place};
use super::*;
use crate::{ResidentRestoreCheckV1, ResidentRestoreV1};

/// The longest new file for two keys in the copy, before it notes the copy
/// that it begins: 64 MiB, less 17 bytes for each key and 4,096.
const LARGEST: u64 = 67_108_864 - 2 * 17 - 4_096;
/// A file within 100 bytes of the longest that a reader takes.
const NEARLY_FULL: u64 = 67_108_864 - 100;
/// The key ids of the file that the lengths are measured with: enough that
/// every length before them is written as it is for millions.
const MEASURED: u32 = 70_000;

/// A log of one entry that names so many key ids. One long entry is written
/// and read far faster than several.
fn one_entry(keys: u32) -> Vec<ResidentLogEntryV1> {
    vec![ResidentLogEntryV1 {
        number: 1,
        time: WallTime::from_micros(1),
        deletion: retention(countless(keys)),
    }]
}

/// The most key ids with which a file is at most `wanted` bytes long, given
/// its length with [`MEASURED`] of them. Each takes 17 bytes.
fn most_keys(wanted: u64, measured: u64) -> std::result::Result<u32, std::num::TryFromIntError> {
    u32::try_from((wanted - measured) / 17).map(|more| MEASURED + more)
}

fn length(state: &TempDir) -> std::io::Result<u64> {
    fs::metadata(key_path(state)).map(|found| found.len())
}

#[test]
fn the_room_for_the_first_copy_is_counted_to_the_byte() {
    let largest = MAX_RESIDENT_KEY_FILE_BYTES - 2 * 17 - 4_096;
    assert!(first_copy_fits(largest, 2));
    assert!(!first_copy_fits(largest + 1, 2));
}

#[test]
fn without_a_backup_starting_again_writes_up_to_the_largest_key_file() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    let store = store_with(Vec::new());

    // A small file gives the length of everything but the key ids.
    holder.content.shared.log = one_entry(MEASURED);
    holder.start_again(&store, 0, now())?;
    let keys = most_keys(NEARLY_FULL, length(&state)?)?;

    holder.content.shared.log = one_entry(keys);
    holder.start_again(&store, 0, now())?;
    let written = length(&state)?;
    assert!(written > NEARLY_FULL - 17 && written <= NEARLY_FULL);
    assert_eq!(holder.content.shared.log.len(), 1);
    Ok(())
}

#[test]
fn the_restarts_before_the_first_copy_stay_within_the_room_kept_for_it() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let kept = [
        handed_out(&mut holder, ROOM)?,
        handed_out(&mut holder, MEMORY)?,
    ];
    let store = store_with(kept.map(active).to_vec());
    holder.content.shared.log = one_entry(1);
    holder.start_again(&store, 0, now())?;
    let room = length(&state)? + 2 * 17 + 4_096;
    drop(holder);

    // Each time the holder is opened again it has lost the sealed copy, and
    // the next one adds another note of a copy that was begun.
    let reopened = || -> std::result::Result<_, Box<dyn std::error::Error>> {
        let settings = placed(&state, place.path());
        let mut holder = ResidentKeyHolder::open(settings, file_key())?;
        host_starts(&mut holder, &store, None)?;
        Ok(holder)
    };
    for _ in 0..5 {
        let mut holder = reopened()?;
        let looked = look(&mut holder, now())?;
        holder.prepare_copy(&looked, now())?.ok_or("no job")?;
        assert!(length(&state)? <= room);
    }
    let mut holder = reopened()?;
    assert_eq!(holder.content.host.begun_copies.len(), 6);
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    assert!(holder.content.host.begun_copies.is_empty());
    assert_eq!(holder.status().deletions_not_final, 0);
    assert!(length(&state)? <= room);

    // The file that a restore writes from that copy has room too.
    let checking_key = holder.status().checking_key.ok_or("no checking key")?;
    drop(holder);
    fs::remove_file(key_path(&state))?;
    let given = ResidentRestoreV1 {
        new_file_key: &[0xd2; 32],
        checking_key,
        receipt: None,
        noted: &[],
        present_file_key: None,
    };
    let settings = placed(&state, place.path());
    let agreed = ResidentRestoreCheckV1::default();
    ResidentKeyHolder::restore(settings, &recovery_key(7)?, &given, agreed, now())?;
    assert!(length(&state)? <= room);
    Ok(())
}

#[test]
fn with_a_backup_starting_again_refuses_a_file_without_room_for_its_first_copy() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, true)?;
    let kept = [
        handed_out(&mut holder, ROOM)?,
        handed_out(&mut holder, MEMORY)?,
    ];
    let store = store_with(kept.map(active).to_vec());

    // A small file gives the length of everything but the key ids.
    holder.content.shared.log = one_entry(MEASURED);
    holder.start_again(&store, 0, now())?;
    let mut unnoted = holder.content.clone();
    unnoted.host.begun_copies.clear();
    let keys = most_keys(LARGEST, unnoted.encoded_len() as u64)? + 1;

    let before = fs::read(key_path(&state))?;
    holder.content.shared.log = one_entry(keys);
    assert_eq!(
        holder.start_again(&store, 0, now()),
        Err(ResidentKeyErrorV1::DeletionDoesNotFit)
    );
    assert!(
        fs::read(key_path(&state))? == before,
        "the key file differs"
    );
    Ok(())
}

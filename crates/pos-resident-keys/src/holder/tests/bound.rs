//! The largest key file that starting again writes: without a backup any that
//! a reader takes, and with one only a file whose first copy can still be
//! confirmed and restored.

use super::copy::{copy, look, place, placed, with_place};
use super::*;
use crate::{ResidentRestoreCheckV1, ResidentRestoreV1};

/// The longest file for two keys in the copy: 64 MiB, less 17 bytes for each
/// key and 4,096.
const LARGEST: u64 = 67_108_864 - 2 * 17 - 4_096;
/// A file within 100 bytes of the longest that a reader takes.
const NEARLY_FULL: u64 = 67_108_864 - 100;
/// The key ids of the file that the lengths are measured with: enough that
/// every length before them is written as it is for millions.
const MEASURED: u32 = 70_000;
/// Times whose encodings are this many bytes longer than that of the time 1.
const LONGER: [(u64, u64); 5] = [(8, 1 << 32), (4, 1 << 16), (2, 1 << 8), (1, 24), (0, 1)];

/// An entry that names `keys` key ids, and four small ones whose times make
/// the log `extra` bytes longer, at most 16.
fn long_log(keys: u32, mut extra: u64) -> Vec<ResidentLogEntryV1> {
    let entry = |time: u64, key_ids| ResidentLogEntryV1 {
        number: 1,
        time: WallTime::from_micros(time),
        deletion: retention(key_ids),
    };
    let mut log = vec![entry(1, countless(keys))];
    for small in 0..4 {
        let (bytes, time) = LONGER
            .into_iter()
            .find(|(bytes, _)| *bytes <= extra)
            .unwrap_or((0, 1));
        extra -= bytes;
        log.push(entry(time, vec![[0xf0 + small; 16]]));
    }
    log
}

/// The log that makes a new file `wanted` bytes long, given the length that
/// one with the measuring log has.
fn log_of(
    wanted: u64,
    measured: u64,
) -> std::result::Result<Vec<ResidentLogEntryV1>, std::num::TryFromIntError> {
    let more = wanted - measured;
    u32::try_from(more / 17).map(|ids| long_log(MEASURED + ids, more % 17))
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
    holder.content.shared.log = long_log(MEASURED, 0);
    holder.start_again(&store, 0, now())?;
    let wanted = log_of(NEARLY_FULL, length(&state)?)?;

    holder.content.shared.log.clone_from(&wanted);
    holder.start_again(&store, 0, now())?;
    assert_eq!(length(&state)?, NEARLY_FULL);
    drop(holder);
    let opened = ResidentKeyHolder::open(config(&state), file_key())?;
    let log = &opened.content.shared.log;
    assert_eq!(log.len(), wanted.len());
    assert!(wanted.iter().all(|entry| log.contains(entry)));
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
    holder.content.shared.log = long_log(1, 0);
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
    Ok(())
}

#[test]
fn the_largest_new_file_takes_its_first_copy_and_a_longer_one_is_refused() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let kept = [
        handed_out(&mut holder, ROOM)?,
        handed_out(&mut holder, MEMORY)?,
    ];
    let store = store_with(kept.map(active).to_vec());

    // A small file gives the length of everything but the key ids.
    holder.content.shared.log = long_log(MEASURED, 0);
    holder.start_again(&store, 0, now())?;
    let measured = length(&state)?;

    let before = fs::read(key_path(&state))?;
    holder.content.shared.log = log_of(LARGEST + 1, measured)?;
    assert_eq!(
        holder.start_again(&store, 0, now()),
        Err(ResidentKeyErrorV1::DeletionDoesNotFit)
    );
    assert!(
        fs::read(key_path(&state))? == before,
        "the key file differs"
    );

    holder.content.shared.log = log_of(LARGEST, measured)?;
    holder.start_again(&store, 0, now())?;
    assert_eq!(length(&state)?, LARGEST);
    assert_eq!(holder.content.shared.log.len(), 5);

    start(&mut holder)?;
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    assert_eq!(holder.status().deletions_not_final, 0);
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
    Ok(())
}

//! Changing the recovery key.

use pos_crypto::resident::copy::open_resident_copy_v1;

use super::copy::{again, copy, copy_path, place, with_place};
use super::*;

/// Whether the copy at a place opens with the recovery key of a fill byte.
fn opens(
    holder: &ResidentKeyHolder,
    place: &TempDir,
    fill: u8,
) -> std::result::Result<std::result::Result<(), ResidentErrorV1>, Box<dyn std::error::Error>> {
    let bytes = fs::read(copy_path(place))?;
    let checking_key = holder.status().checking_key.ok_or("no checking key")?;
    let key = recovery_key(fill)?;
    let opened = open_resident_copy_v1(&bytes, ResidentHolderV1::Gateway, checking_key, &key);
    Ok(opened.map(drop))
}

fn other() -> std::result::Result<ResidentRecoveryPublicKeyV1, ResidentErrorV1> {
    recovery_key(9).map(|key| key.public_key())
}

#[test]
fn later_copies_are_sealed_to_the_new_key_and_hold_a_new_code() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    let code = holder.content.shared.check_code.ok_or("no code")?;
    holder.enter_check_code(code, &[])?;
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    let status = holder.status();
    assert_eq!(opens(&holder, &place, 7)?, Ok(()));

    // The present key changes nothing.
    assert_eq!(holder.change_recovery_key(recovery()?, &[]), Ok(false));
    assert!(
        holder.content.shared.check_code == Some(code),
        "the check code differs"
    );
    assert!(holder.status().check_code_entered);
    assert_eq!(holder.status().file_number, status.file_number);
    assert_eq!(holder.status().next_copy_try, Some(days(1)));

    assert_eq!(holder.change_recovery_key(other()?, &[]), Ok(true));
    let changed = holder.status();
    assert!(
        holder.content.shared.check_code != Some(code),
        "the check code is the same"
    );
    assert!(!changed.check_code_entered);
    assert_eq!(changed.file_number, status.file_number + 1);
    assert_eq!(changed.next_copy_try, Some(WallTime::from_micros(0)));
    assert!(changed.receipt == status.receipt);
    assert!(
        changed.checking_key == status.checking_key,
        "the checking key differs"
    );
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    assert_eq!(opens(&holder, &place, 9)?, Ok(()));
    assert_eq!(
        opens(&holder, &place, 7)?,
        Err(ResidentErrorV1::ContextMismatch)
    );
    Ok(())
}

#[test]
fn it_is_refused_without_a_backup_and_reports_what_it_cant_write() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    assert_eq!(
        holder.change_recovery_key(other()?, &[]),
        Err(ResidentKeyErrorV1::NoBackup)
    );
    holder.set_up_backup(recovery()?, &[])?;
    let facts = holder.facts();
    holder.fill = |_| Err(getrandom::Error::UNSUPPORTED);
    assert_eq!(
        holder.change_recovery_key(other()?, &[]),
        Err(ResidentKeyErrorV1::Entropy)
    );
    holder.fill = getrandom::fill;
    holder.hook = fail_at(Step::Written, 1);
    assert_eq!(
        holder.change_recovery_key(other()?, &[]),
        Err(ResidentKeyErrorV1::NotWritten)
    );
    assert_eq!(holder.facts(), facts);
    holder.phase = Phase::Closed;
    assert_eq!(
        holder.change_recovery_key(other()?, &[]),
        Err(ResidentKeyErrorV1::Closed)
    );
    Ok(())
}

#[test]
fn a_change_can_be_run_again_after_a_crash_at_any_step() -> TestResult {
    for step in STEPS {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        copy(&mut holder, now())?;
        let code = holder.content.shared.check_code;
        holder.hook = crash_at(step);
        let next = other()?;
        let crashed = catch_unwind(AssertUnwindSafe(|| holder.change_recovery_key(next, &[])));
        assert!(crashed.is_err(), "{step:?}");
        drop(holder);
        let mut holder = again(&state, &place)?;
        holder.change_recovery_key(next, &[])?;
        assert!(holder.content.shared.check_code != code, "{step:?}");
        assert!(finished(&state), "{step:?}");
        copy(&mut holder, days(1))?.ok_or("not confirmed")?;
        assert_eq!(opens(&holder, &place, 9)?, Ok(()), "{step:?}");
    }
    Ok(())
}

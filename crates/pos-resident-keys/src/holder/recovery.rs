//! Changing the recovery key that copies are sealed to.

use pos_core::ResidentNotedFileV1;
use pos_crypto::resident::keys::ResidentRecoveryPublicKeyV1;

use super::{random, ResidentKeyHolder, Result};
use crate::ResidentKeyErrorV1;

impl ResidentKeyHolder {
    /// Takes another public recovery key. Copies from now on are sealed to it
    /// and hold a new check code, which isn't entered yet. The signing seed
    /// and the receipt stay. Given the present key it changes nothing, so an
    /// interrupted change can be run again.
    ///
    /// Returns whether the key changed. The private half of the old one may
    /// only be destroyed after a change and a confirmed, proven copy. `noted`
    /// is what the store has noted of this holder's key files.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`] while the key file is older than
    /// `noted` says, [`ResidentKeyErrorV1::NoBackup`] without a backup,
    /// [`ResidentKeyErrorV1::Closed`], [`ResidentKeyErrorV1::Entropy`] and the
    /// errors of a write.
    pub fn change_recovery_key(
        &mut self,
        recovery: ResidentRecoveryPublicKeyV1,
        noted: &[ResidentNotedFileV1],
    ) -> Result<bool> {
        let leave = self.not_older_than(noted)?;
        let mut next = self.content.clone();
        let Some(backup) = next.host.backup.as_mut() else {
            return Err(ResidentKeyErrorV1::NoBackup);
        };
        if backup.recovery_public_key == recovery {
            return Ok(false);
        }
        backup.recovery_public_key = recovery;
        random::<5>(self.fill).and_then(|code| {
            next.shared.check_code = Some(*code);
            next.host.check_code_entered = false;
            self.commit(next, leave).map(|()| {
                self.copies.due_now();
                true
            })
        })
    }
}

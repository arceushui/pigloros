//! Leave to change the key file, which every change takes.
//!
//! A change raises the file's number. Made before a start has accepted the
//! file, it could raise an older file to the number that the store notes. A
//! start would then take it for the latest, and what only the newer one had
//! logged would never be logged again.

use pos_core::ResidentNotedFileV1;

use super::{Phase, ResidentKeyHolder, Result};
use crate::{noted_number, ResidentKeyErrorV1, ResidentStartPlanV1, ResidentStartRefusalV1};

/// Leave to change the key file. Only the ways here give it.
#[derive(Clone, Copy)]
pub(super) struct Leave(());

impl ResidentKeyHolder {
    /// For what only a started holder does.
    pub(super) fn started(&self) -> Result<Leave> {
        self.usable().map(|()| Leave(()))
    }

    /// For what can also be done before a start: the store's noted files must
    /// not have a higher number for this one.
    pub(super) fn not_older_than(&self, noted: &[ResidentNotedFileV1]) -> Result<Leave> {
        self.not_closed().and_then(|()| {
            let noted = noted_number(noted, self.content.shared.file_id);
            if noted.is_some_and(|number| number > self.content.shared.number) {
                Err(ResidentStartRefusalV1::KeyFileLostOrOld.into())
            } else {
                Ok(Leave(()))
            }
        })
    }

    /// For the first change of a start. Its plan is from
    /// [`crate::check_start`], which has accepted the file under the id and
    /// number that the plan holds.
    pub(super) fn accepted(&self, plan: &ResidentStartPlanV1) -> Result<Leave> {
        self.not_closed().and_then(|()| {
            let shared = &self.content.shared;
            if plan.accepted == (shared.file_id, shared.number) {
                Ok(Leave(()))
            } else {
                Err(ResidentKeyErrorV1::StalePlan)
            }
        })
    }

    /// For the last change of a start.
    pub(super) fn starting(&self) -> Result<Leave> {
        self.not_closed().and_then(|()| {
            if self.phase == Phase::Starting {
                Ok(Leave(()))
            } else {
                Err(ResidentKeyErrorV1::NotStarted)
            }
        })
    }
}

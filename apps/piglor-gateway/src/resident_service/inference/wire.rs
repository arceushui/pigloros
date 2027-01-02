//! What the inference service says and is told, as the start check has it.

use std::num::NonZeroU64;

use pos_core::ResidentHolderV1;
use pos_crypto::resident::channel::{
    ResidentChannelFilePlanV1, ResidentChannelFileV1, ResidentChannelPlaceV1,
    ResidentChannelRefusalV1,
};
use pos_resident_keys::{
    ResidentFileFactsV1, ResidentFilePlanV1, ResidentKeyFactV1, ResidentLogFactV1,
    ResidentPlaceAnswerV1, ResidentStartRefusalV1,
};

/// What the service's key file says.
pub(crate) fn file_facts(file: ResidentChannelFileV1) -> ResidentFileFactsV1 {
    let held = file.held_numbers;
    ResidentFileFactsV1 {
        holder: ResidentHolderV1::Inference,
        file_id: file.file_id,
        number: file.number,
        dropped_through: file.dropped_through,
        just_restored: file.just_restored,
        keys: file
            .keys
            .iter()
            .map(|key| ResidentKeyFactV1 {
                key_id: key.key_id,
                role: key.role,
                handed_out: key.handed_out,
                kept_out_of_copy: key.kept_out_of_copy,
            })
            .collect(),
        // The numbers ascend, as the message's reader has checked.
        log: file
            .log
            .into_iter()
            .map(|entry| ResidentLogFactV1 {
                held: held.binary_search(&entry.number).is_ok(),
                entry,
            })
            .collect(),
        confirmed_number: file.confirmed_number,
        stands_in: file.stands_in,
        backup: file.backup,
    }
}

pub(crate) const fn place(answer: ResidentChannelPlaceV1) -> ResidentPlaceAnswerV1 {
    match answer {
        ResidentChannelPlaceV1::Away => ResidentPlaceAnswerV1::Away,
        ResidentChannelPlaceV1::NotOurs => ResidentPlaceAnswerV1::NotOurs,
        ResidentChannelPlaceV1::Empty { writable } => ResidentPlaceAnswerV1::Empty { writable },
        ResidentChannelPlaceV1::Confirmed { writable } => {
            ResidentPlaceAnswerV1::Confirmed { writable }
        }
        ResidentChannelPlaceV1::Replaceable { writable } => {
            ResidentPlaceAnswerV1::Replaceable { writable }
        }
    }
}

pub(crate) fn file_plan(plan: &ResidentFilePlanV1) -> ResidentChannelFilePlanV1 {
    ResidentChannelFilePlanV1 {
        file_id: plan.file_id,
        number: plan.number,
        log: plan.actions.log.clone(),
        destroy: plan.actions.destroy.clone(),
        mark: plan.actions.mark.clone(),
    }
}

pub(crate) fn refusal(refusal: ResidentStartRefusalV1) -> ResidentChannelRefusalV1 {
    // The check never counts zero keys.
    let counted = |count: usize| NonZeroU64::new(count as u64).unwrap_or(NonZeroU64::MIN);
    match refusal {
        ResidentStartRefusalV1::ResidentStoreDamaged => ResidentChannelRefusalV1::StoreDamaged,
        ResidentStartRefusalV1::KeyFileLostOrOld => ResidentChannelRefusalV1::KeyFileLostOrOld,
        ResidentStartRefusalV1::CopyNotOurs => ResidentChannelRefusalV1::CopyNotOurs,
        ResidentStartRefusalV1::DatabaseTooOld => ResidentChannelRefusalV1::DatabaseTooOld,
        ResidentStartRefusalV1::UnknownHandedOutKeys(count) => {
            ResidentChannelRefusalV1::UnknownHandedOutKeys(counted(count))
        }
        ResidentStartRefusalV1::KeysLost(count) => {
            ResidentChannelRefusalV1::KeysLost(counted(count))
        }
    }
}

//! What the key file says and is told, as the messages have it.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use pos_crypto::resident::channel::{
    ResidentChannelFilePlanV1, ResidentChannelFileV1, ResidentChannelKeyV1, ResidentChannelPlaceV1,
    ResidentChannelStateV1,
};
use pos_crypto::resident::key_file::ResidentReceiptNoteV1;
use pos_resident_keys::{
    ResidentFileActionsV1, ResidentFileFactsV1, ResidentFilePlanV1, ResidentKeyHolder,
    ResidentNotOursHoldV1, ResidentPlaceAnswerV1, ResidentReceiptStateV1,
};

/// What the key file says, which has no key in it.
pub(crate) fn file(facts: ResidentFileFactsV1) -> ResidentChannelFileV1 {
    let held: BTreeSet<u64> = facts
        .log
        .iter()
        .filter(|fact| fact.held)
        .map(|fact| fact.entry.number)
        .collect();
    ResidentChannelFileV1 {
        file_id: facts.file_id,
        number: facts.number,
        dropped_through: facts.dropped_through,
        just_restored: facts.just_restored,
        stands_in: facts.stands_in,
        backup: facts.backup,
        confirmed_number: facts.confirmed_number,
        keys: facts
            .keys
            .iter()
            .map(|key| ResidentChannelKeyV1 {
                key_id: key.key_id,
                role: key.role,
                handed_out: key.handed_out,
                kept_out_of_copy: key.kept_out_of_copy,
            })
            .collect(),
        log: facts.log.into_iter().map(|fact| fact.entry).collect(),
        held_numbers: held.into_iter().collect(),
    }
}

pub(crate) const fn place(answer: ResidentPlaceAnswerV1) -> ResidentChannelPlaceV1 {
    match answer {
        ResidentPlaceAnswerV1::Away => ResidentChannelPlaceV1::Away,
        ResidentPlaceAnswerV1::NotOurs => ResidentChannelPlaceV1::NotOurs,
        ResidentPlaceAnswerV1::Empty { writable } => ResidentChannelPlaceV1::Empty { writable },
        ResidentPlaceAnswerV1::Confirmed { writable } => {
            ResidentChannelPlaceV1::Confirmed { writable }
        }
        ResidentPlaceAnswerV1::Replaceable { writable } => {
            ResidentChannelPlaceV1::Replaceable { writable }
        }
    }
}

pub(crate) fn file_plan(plan: ResidentChannelFilePlanV1) -> ResidentFilePlanV1 {
    ResidentFilePlanV1 {
        file_id: plan.file_id,
        number: plan.number,
        actions: ResidentFileActionsV1 {
            log: plan.log,
            destroy: plan.destroy,
            mark: plan.mark,
        },
    }
}

/// How the keys stand. `noted` is the number that the store has noted for this
/// file, and a note is due while the file's own is higher. `full` says that the
/// last new keys didn't fit.
pub(crate) fn state(
    holder: &ResidentKeyHolder,
    noted: Option<NonZeroU64>,
    full: bool,
) -> ResidentChannelStateV1 {
    let status = holder.status();
    let note = holder.store_note().file;
    ResidentChannelStateV1 {
        ready: status.ready.iter().map(|(_, count)| *count as u64).sum(),
        note: (note.number > noted).then_some(note),
        receipt: match status.receipt {
            ResidentReceiptStateV1::Latest(receipt) => Some(ResidentReceiptNoteV1 {
                number: receipt.number,
                time: receipt.time,
            }),
            ResidentReceiptStateV1::NoCopy | ResidentReceiptStateV1::AfterNextDeletion => None,
        },
        deletions_not_final: status.deletions_not_final as u64,
        backup_proven: status.check_code_entered,
        // A copy that isn't ours holds back, also while its disk is away.
        second_place: match status.not_ours_hold {
            ResidentNotOursHoldV1::On => Some(ResidentChannelPlaceV1::NotOurs),
            ResidentNotOursHoldV1::Off => status.last_answer.map(place),
        },
        full: full || status.file_is_large,
    }
}

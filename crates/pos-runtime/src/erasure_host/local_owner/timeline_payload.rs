//! The `timeline-payload` check.
//!
//! The content of a Timeline is gone once every one of its rows is sealed and
//! every key that the rows name is the erased person's and is destroyed. The
//! store shows the stored form, so no key is needed. One store command reads
//! one page, and the Timeline is frozen, so no row changes between two pages.

use std::collections::BTreeMap;

use pos_core::{
    local_erasure_timeline_payload_v1, EntityId, ErasureErrorV1, ErasureHostErrorV1,
    ErasureOwnerCommandV1, ErasureReferenceV1, ErasureReplayClaimV1, ErasureRetryAdmissionV1,
    KeyRoleV1, LocalErasureRedactionV1, LocalOwnerEffectV1, TimelineId,
};
use pos_store::StoredRowsPageV1;

use super::{
    artifact_record, awaits_key, committed, loaded_registry, negative, request_authorization,
    scope_timelines,
};
use crate::erasure_host::{
    map_erasure_error,
    person_data::{person_key_destroyed, person_keys_destroyed},
    ErasureHostStore, LocalOwnerRunV1,
};

/// The most rows that one store command reads for the check.
const PAGE_ROWS: usize = 8_192;

/// The most stored bytes that one store command reads for the check.
const PAGE_BYTES: usize = 8 * 1024 * 1024;

/// Where the unfinished checks stand, by obligation. The host keeps them in
/// memory only, so after a restart a check begins again.
pub(in crate::erasure_host) type PayloadChecksV1 = BTreeMap<ErasureReferenceV1, PayloadCheckV1>;

/// Where the check of one obligation stands.
#[derive(Debug, Default)]
pub(in crate::erasure_host) struct PayloadCheckV1 {
    /// Where the next page starts, none for the first.
    after: Option<Vec<u8>>,
    /// Whether a row read so far still holds content.
    kept: bool,
}

impl PayloadCheckV1 {
    /// Take in the next `page`: `None` while pages remain, else whether every
    /// row was sealed under a key that `gone` names as destroyed.
    fn take(
        &mut self,
        page: StoredRowsPageV1,
        gone: impl Fn(EntityId, u64) -> bool,
    ) -> Option<bool> {
        self.kept |= page.clear || !page.keys.iter().all(|&(person, epoch)| gone(person, epoch));
        self.after = page.next;
        self.after.is_none().then_some(!self.kept)
    }
}

/// The ELAD1 effect of a positive `timeline-payload` command: the content is
/// destroyed and only the structure stays.
pub(super) fn payload_record(
    command: &ErasureOwnerCommandV1,
) -> Result<LocalOwnerEffectV1, ErasureErrorV1> {
    artifact_record(
        command,
        LocalErasureRedactionV1::Destroyed,
        ErasureReplayClaimV1::StructuralOnly,
    )
}

/// One store command of a `timeline-payload` command of `active`.
///
/// It is held back while a person key of the request is still to be destroyed,
/// because its result would be a wrong permanent negative. Otherwise it reads
/// one page, and after the last page it commits the positive ELAD1 or the
/// permanent negative `ArtifactDeletionFailed`.
///
/// # Errors
/// The payload-free error of a registry, scope, request or page that cannot be
/// read, or of a result that cannot be committed. The check keeps its place.
pub(super) fn run(
    store: &mut dyn ErasureHostStore,
    checks: &mut PayloadChecksV1,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
) -> Result<LocalOwnerRunV1, ErasureHostErrorV1> {
    awaits_key(store, command, active, |identity| {
        identity.role == KeyRoleV1::SubjectDataEncryption
    })
    .and_then(|awaits| {
        if awaits {
            Ok(LocalOwnerRunV1::Held)
        } else {
            next_page(store, checks, command)
        }
    })
}

/// The Timeline of the request's scope that `command` targets.
///
/// # Errors
/// [`ErasureHostErrorV1::Conflict`] when the target names none; otherwise the
/// payload-free read error.
fn payload_timeline(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<TimelineId, ErasureHostErrorV1> {
    scope_timelines(store, command.request).and_then(|timelines| {
        timelines
            .into_iter()
            .find(|timeline| {
                local_erasure_timeline_payload_v1(*timeline)
                    == Ok(command.destruction.target.artifact_digest)
            })
            .ok_or(ErasureHostErrorV1::Conflict)
    })
}

/// The person whose data the request erases.
///
/// # Errors
/// The payload-free error of an unreadable request or authorization.
pub(super) fn request_person(
    store: &dyn ErasureHostStore,
    request: ErasureReferenceV1,
) -> Result<EntityId, ErasureHostErrorV1> {
    request_authorization(store, request)
        .map(|(_, authorization)| authorization.actor_entity)
        .map_err(map_erasure_error)
}

/// Read the next page of `command`'s Timeline, and commit the result after
/// the last.
fn next_page(
    store: &mut dyn ErasureHostStore,
    checks: &mut PayloadChecksV1,
    command: &ErasureOwnerCommandV1,
) -> Result<LocalOwnerRunV1, ErasureHostErrorV1> {
    let obligation = command.destruction.obligation;
    payload_timeline(store, command).and_then(|timeline| {
        request_person(store, command.request).and_then(|erased| {
            loaded_registry(store).and_then(|registry| {
                let after = checks.entry(obligation).or_default().after.as_deref();
                store
                    .stored_rows_page(timeline, after, PAGE_ROWS, PAGE_BYTES)
                    .ok()
                    .ok_or(ErasureHostErrorV1::AdapterFailure)
                    .map(|page| {
                        checks
                            .entry(obligation)
                            .or_default()
                            .take(page, |person, epoch| {
                                person == erased
                                    && person_key_destroyed(registry.as_ref(), person, epoch)
                            })
                    })
                    .and_then(|read| {
                        read.map_or(Ok(LocalOwnerRunV1::Unfinished), |sealed| {
                            checks.remove(&obligation);
                            let gone = sealed && person_keys_destroyed(registry.as_ref(), erased);
                            concluded(store, command, gone).map(LocalOwnerRunV1::Ran)
                        })
                    })
            })
        })
    })
}

/// Commit the result of a finished check.
fn concluded(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    gone: bool,
) -> Result<pos_core::ErasureOwnerResultV1, ErasureHostErrorV1> {
    if gone {
        payload_record(command)
            .map_err(map_erasure_error)
            .and_then(|effect| committed(store, command, None, effect))
    } else {
        negative(store, command, ErasureErrorV1::ArtifactDeletionFailed)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn page(next: Option<Vec<u8>>, clear: bool, keys: Vec<(EntityId, u64)>) -> StoredRowsPageV1 {
        StoredRowsPageV1 { next, clear, keys }
    }

    #[test]
    fn a_check_has_no_result_until_its_last_page() {
        let person = EntityId::new();
        let gone = |of: EntityId, epoch: u64| of == person && epoch == 1;
        let mut check = PayloadCheckV1::default();
        assert_eq!(
            check.take(page(Some(vec![1]), false, vec![(person, 1)]), gone),
            None
        );
        assert_eq!(check.after, Some(vec![1]));
        assert_eq!(check.take(page(None, false, Vec::new()), gone), Some(true));
        assert_eq!(check.after, None);
    }

    #[test]
    fn a_clear_row_or_a_key_that_is_not_gone_keeps_the_content() {
        let person = EntityId::new();
        let gone = |of: EntityId, epoch: u64| of == person && epoch == 1;
        for kept in [
            page(Some(vec![1]), true, Vec::new()),
            page(Some(vec![1]), false, vec![(person, 1), (person, 2)]),
            page(Some(vec![1]), false, vec![(EntityId::new(), 1)]),
        ] {
            let mut check = PayloadCheckV1::default();
            assert_eq!(check.take(kept, gone), None);
            assert_eq!(check.take(page(None, false, Vec::new()), gone), Some(false));
        }
    }
}

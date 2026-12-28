//! `MemoryStore` adapter for Gateway-managed revisions (#304).
//!
//! Revisions, tombstones and idempotency records are process-local maps of
//! this adapter instance. A commit reads the instance's mode binding and
//! attached epoch exactly as the append choke point does (ADR-134 §8), and
//! erasure replaces a stored revision with its tombstone, dropping its
//! content, and clears the request digest its idempotency record kept.

use std::{collections::BTreeMap, num::NonZeroU64};

use pos_core::{
    admit_gateway_revision_v1, ensure_gateway_revision_capacity_v1,
    gateway_revision_erasure_keys_v1, replay_gateway_revision_v1, EntityId,
    GatewayModeBindingRecordV1, GatewayRevisionCommitV1, GatewayRevisionDraftV1,
    GatewayRevisionErasurePermitV1, GatewayRevisionErrorV1, GatewayRevisionKeyV1,
    GatewayRevisionKindV1, GatewayRevisionPortV1, GatewayRevisionStateV1,
    GatewayRevisionTombstoneV1, ERASED_GATEWAY_REVISION_REQUEST_DIGEST,
};

use super::{export_seal::MemoryExportSealsV1, MemoryStore};
use crate::resident_keys::person::ensure_sealed_revision;

/// The idempotency identity of one request: Principal, family and key
/// digest.
type RequestIdentityV1 = ([u8; 16], GatewayRevisionKindV1, [u8; 32]);

/// The revision an earlier request committed and that request's digest.
type StoredRequestV1 = (GatewayRevisionKeyV1, [u8; 32]);

/// Every revision state and idempotency record of one adapter instance.
#[derive(Debug, Default)]
pub(super) struct MemoryGatewayRevisionsV1 {
    states: BTreeMap<GatewayRevisionKeyV1, GatewayRevisionStateV1>,
    requests: BTreeMap<RequestIdentityV1, StoredRequestV1>,
    /// How many keys each subject holds, stored and erased: a commit adds
    /// one and an erasure none.
    subject_counts: BTreeMap<EntityId, usize>,
    /// The export seals of subjects' exports.
    pub(super) seals: MemoryExportSealsV1,
}

impl MemoryGatewayRevisionsV1 {
    /// The highest revision of the `kind` resource `resource_id`, stored or
    /// erased.
    fn head(&self, kind: GatewayRevisionKindV1, resource_id: [u8; 16]) -> Option<NonZeroU64> {
        self.states
            .keys()
            .filter(|key| key.kind() == kind && key.resource_id() == resource_id)
            .map(GatewayRevisionKeyV1::revision)
            .max()
    }

    /// The keys of every revision of `subject`, stored or erased, in key
    /// order.
    fn subject_keys(&self, subject: EntityId) -> impl Iterator<Item = GatewayRevisionKeyV1> + '_ {
        self.states
            .iter()
            .filter(move |(_, state)| state.tombstone().subject() == subject)
            .map(|(key, _)| *key)
    }

    /// How many keys `subject` holds, stored and erased.
    fn subject_count(&self, subject: EntityId) -> usize {
        self.subject_counts.get(&subject).copied().unwrap_or(0)
    }

    /// Replace the stored revision `key` with its tombstone and clear the
    /// request digest its idempotency record kept.
    pub(super) fn erase(
        &mut self,
        key: GatewayRevisionKeyV1,
    ) -> Option<GatewayRevisionTombstoneV1> {
        let tombstone = self.states.get(&key).map(|state| *state.tombstone());
        if let Some(tombstone) = tombstone {
            self.states
                .insert(key, GatewayRevisionStateV1::Erased(tombstone));
            clear_request_digest(&mut self.requests, key);
        }
        tombstone
    }

    /// Replace every stored revision of `subject` with its tombstone, and
    /// answer how many there were.
    pub(super) fn erase_subject(&mut self, subject: EntityId) -> usize {
        let mut erased = 0;
        for (key, state) in &mut self.states {
            let GatewayRevisionStateV1::Present(record) = state else {
                continue;
            };
            let tombstone = *record.tombstone();
            if tombstone.subject() == subject {
                *state = GatewayRevisionStateV1::Erased(tombstone);
                clear_request_digest(&mut self.requests, *key);
                erased += 1;
            }
        }
        erased
    }

    /// The answer to a retry of a stored request.
    fn replay(
        &self,
        stored: &StoredRequestV1,
        draft: &GatewayRevisionDraftV1,
    ) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        let (key, request_digest) = stored;
        replay_gateway_revision_v1(self.states.get(key).cloned(), *request_digest, draft)
    }

    /// Admit a fresh request under `mode` and record it, unless `sealed`
    /// refuses its content.
    fn admit(
        &mut self,
        identity: RequestIdentityV1,
        draft: &GatewayRevisionDraftV1,
        mode: GatewayModeBindingRecordV1,
        sealed: Result<(), GatewayRevisionErrorV1>,
    ) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        let parent = draft.parent_key().and_then(|key| self.states.get(&key));
        let head = self.head(draft.idempotency().kind(), draft.resource_id());
        admit_gateway_revision_v1(draft, parent, head)
            .and(sealed)
            .and_then(|()| ensure_gateway_revision_capacity_v1(self.subject_count(draft.subject())))
            .map(|()| {
                *self.subject_counts.entry(draft.subject()).or_default() += 1;
                let record = draft.to_record(mode);
                let key = record.tombstone().key();
                self.states
                    .insert(key, GatewayRevisionStateV1::Present(record.clone()));
                self.requests
                    .insert(identity, (key, draft.idempotency().request_digest()));
                GatewayRevisionCommitV1::Committed(record)
            })
    }
}

/// Clear the request digest that the idempotency record of `key` kept.
fn clear_request_digest(
    requests: &mut BTreeMap<RequestIdentityV1, StoredRequestV1>,
    key: GatewayRevisionKeyV1,
) {
    requests
        .values_mut()
        .filter(|(revision, _)| *revision == key)
        .for_each(|(_, digest)| *digest = ERASED_GATEWAY_REVISION_REQUEST_DIGEST);
}

/// The idempotency identity that `draft` is recorded under.
const fn identity_of(draft: &GatewayRevisionDraftV1) -> RequestIdentityV1 {
    let request = draft.idempotency();
    (request.principal_id(), request.kind(), request.key_digest())
}

impl GatewayRevisionPortV1 for MemoryStore {
    fn commit_gateway_revision(
        &mut self,
        draft: GatewayRevisionDraftV1,
    ) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        let identity = identity_of(&draft);
        let revisions = &mut self.gateway_revisions;
        if let Some(stored) = revisions.requests.get(&identity) {
            return revisions.replay(stored, &draft);
        }
        let registry = self.key_registry.clone().unwrap_or_default();
        let parent = draft
            .parent_key()
            .and_then(|key| revisions.states.get(&key));
        let sealed = ensure_sealed_revision(&registry, &draft, parent);
        self.mode_binding
            .revision_mode()
            .and_then(|mode| revisions.admit(identity, &draft, mode, sealed))
    }

    fn gateway_revision_of_request(
        &mut self,
        draft: &GatewayRevisionDraftV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        let revisions = &self.gateway_revisions;
        revisions
            .requests
            .get(&identity_of(draft))
            .map(|(key, _)| {
                revisions
                    .states
                    .get(key)
                    .cloned()
                    .ok_or(GatewayRevisionErrorV1::InvalidRecord)
            })
            .transpose()
    }

    fn load_gateway_revision(
        &self,
        key: GatewayRevisionKeyV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        Ok(self.gateway_revisions.states.get(&key).cloned())
    }

    fn load_gateway_revision_of(
        &self,
        key: GatewayRevisionKeyV1,
        subject: EntityId,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        self.load_gateway_revision(key)
            .map(|state| state.filter(|state| state.tombstone().subject() == subject))
    }

    fn gateway_revisions_of_subject(
        &self,
        subject: EntityId,
        maximum: usize,
    ) -> Result<Vec<GatewayRevisionKeyV1>, GatewayRevisionErrorV1> {
        Ok(self
            .gateway_revisions
            .subject_keys(subject)
            .take(maximum.saturating_add(1))
            .collect())
    }

    fn erase_gateway_revision(
        &mut self,
        permit: GatewayRevisionErasurePermitV1,
    ) -> Result<Option<GatewayRevisionTombstoneV1>, GatewayRevisionErrorV1> {
        Ok(self.gateway_revisions.erase(permit.key()))
    }

    fn erase_gateway_revisions(
        &mut self,
        permits: Vec<GatewayRevisionErasurePermitV1>,
    ) -> Result<Vec<Option<GatewayRevisionTombstoneV1>>, GatewayRevisionErrorV1> {
        gateway_revision_erasure_keys_v1(&permits).map(|keys| {
            keys.into_iter()
                .map(|key| self.gateway_revisions.erase(key))
                .collect()
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{EntityId, GatewayRevisionErasureHostV1, GatewayRevisionIdempotencyV1};

    use super::*;

    fn draft(resource: u8, request: u8, subject: EntityId) -> GatewayRevisionDraftV1 {
        GatewayRevisionDraftV1::try_new(
            GatewayRevisionIdempotencyV1::new(
                [1; 16],
                GatewayRevisionKindV1::Preference,
                [request; 32],
                [3; 32],
            ),
            [resource; 16],
            None,
            subject,
            [5; 32],
            vec![6],
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string())))
    }

    #[test]
    fn a_subjects_count_rises_on_a_fresh_commit_only() {
        let mut store = MemoryStore::new();
        let binding = pos_core::GatewayModeBindingRecordV1::new(
            pos_core::GatewayModeProfileRefV1::try_new("gateway-mode-local-v1", [7; 32])
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string()))),
            NonZeroU64::MIN,
        );
        let (subject, other) = (EntityId::new(), EntityId::new());
        let revisions = &mut store.gateway_revisions;
        let identity = |request: u8| ([1; 16], GatewayRevisionKindV1::Preference, [request; 32]);
        assert_eq!(revisions.subject_count(subject), 0);
        assert!(revisions
            .admit(identity(1), &draft(1, 1, subject), binding.clone(), Ok(()))
            .is_ok());
        assert_eq!(revisions.subject_count(subject), 1);
        let refused = revisions.admit(identity(2), &draft(1, 2, subject), binding.clone(), Ok(()));
        assert_eq!(refused, Err(GatewayRevisionErrorV1::ParentNotHead));
        assert_eq!(revisions.subject_count(subject), 1);
        assert!(revisions
            .admit(identity(3), &draft(2, 3, subject), binding.clone(), Ok(()))
            .is_ok());
        assert!(revisions
            .admit(identity(4), &draft(3, 4, other), binding.clone(), Ok(()))
            .is_ok());
        assert_eq!(
            (
                revisions.subject_count(subject),
                revisions.subject_count(other)
            ),
            (2, 1)
        );
        let key = draft(1, 1, subject).key();
        assert!(revisions.erase(key).is_some());
        assert_eq!(revisions.subject_count(subject), 2);
        revisions.subject_counts.insert(subject, 4_095);
        assert!(revisions
            .admit(identity(5), &draft(4, 5, subject), binding.clone(), Ok(()))
            .is_ok());
        assert_eq!(
            revisions.admit(identity(6), &draft(5, 6, subject), binding, Ok(())),
            Err(GatewayRevisionErrorV1::SubjectRevisionLimit)
        );
        assert_eq!(revisions.subject_count(subject), 4_096);
    }

    fn binding() -> GatewayModeBindingRecordV1 {
        GatewayModeBindingRecordV1::new(
            pos_core::GatewayModeProfileRefV1::try_new("gateway-mode-local-v1", [7; 32])
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string()))),
            NonZeroU64::MIN,
        )
    }

    fn assert_counts_match(revisions: &MemoryGatewayRevisionsV1, subjects: &[EntityId]) {
        for subject in subjects {
            assert_eq!(
                revisions.subject_count(*subject),
                revisions.subject_keys(*subject).count()
            );
        }
    }

    fn identity(request: u8) -> RequestIdentityV1 {
        ([1; 16], GatewayRevisionKindV1::Preference, [request; 32])
    }

    fn erasure_permit(key: GatewayRevisionKeyV1) -> GatewayRevisionErasurePermitV1 {
        GatewayRevisionErasureHostV1::new().authorize_erasure(key)
    }

    #[test]
    fn a_subjects_count_equals_the_keys_it_holds_through_every_operation() {
        let mut store = MemoryStore::new();
        let (subject, other) = (EntityId::new(), EntityId::new());
        let both = [subject, other];
        for resource in 1..=5 {
            let admitted = store.gateway_revisions.admit(
                identity(resource),
                &draft(resource, resource, subject),
                binding(),
                Ok(()),
            );
            assert!(admitted.is_ok());
            assert_counts_match(&store.gateway_revisions, &both);
        }
        for resource in 6..=8 {
            let admitted = store.gateway_revisions.admit(
                identity(resource),
                &draft(resource, resource, other),
                binding(),
                Ok(()),
            );
            assert!(admitted.is_ok());
            assert_counts_match(&store.gateway_revisions, &both);
        }
        assert_eq!(
            (
                store.gateway_revisions.subject_count(subject),
                store.gateway_revisions.subject_count(other)
            ),
            (5, 3)
        );
        let revisions = &mut store.gateway_revisions;
        let stored = revisions.requests.get(&identity(1)).copied();
        let replayed = stored.map(|stored| revisions.replay(&stored, &draft(1, 1, subject)));
        assert!(matches!(
            replayed,
            Some(Ok(GatewayRevisionCommitV1::Replayed(_)))
        ));
        assert_counts_match(revisions, &both);
        let refused = revisions.admit(identity(9), &draft(1, 9, subject), binding(), Ok(()));
        assert_eq!(refused, Err(GatewayRevisionErrorV1::ParentNotHead));
        assert_counts_match(revisions, &both);
    }

    #[test]
    fn erasing_keeps_a_subjects_count_whatever_the_key() {
        let mut store = MemoryStore::new();
        let (subject, other) = (EntityId::new(), EntityId::new());
        for resource in 1..=3 {
            let admitted = store.gateway_revisions.admit(
                identity(resource),
                &draft(resource, resource, subject),
                binding(),
                Ok(()),
            );
            assert!(admitted.is_ok());
        }
        let key = |resource: u8| draft(resource, resource, subject).key();
        let unknown = draft(40, 40, other).key();
        assert_eq!(store.gateway_revisions.subject_count(subject), 3);
        assert_eq!(
            store.erase_gateway_revision(erasure_permit(unknown)),
            Ok(None)
        );
        assert_counts_match(&store.gateway_revisions, &[subject, other]);
        assert!(matches!(
            store.erase_gateway_revision(erasure_permit(key(1))),
            Ok(Some(_))
        ));
        assert_eq!(store.gateway_revisions.subject_count(subject), 3);
        let erased = store.erase_gateway_revisions(
            [key(1), key(2), unknown, key(2)]
                .into_iter()
                .map(erasure_permit)
                .collect(),
        );
        assert!(matches!(
            erased.as_deref(),
            Ok([Some(_), Some(_), None, Some(_)])
        ));
        assert_eq!(store.gateway_revisions.subject_count(subject), 3);
        assert_eq!(store.gateway_revisions.subject_count(other), 0);
        assert_counts_match(&store.gateway_revisions, &[subject, other]);
    }

    #[test]
    fn erasing_a_subject_clears_its_request_digests_only() {
        let mut revisions = MemoryGatewayRevisionsV1::default();
        let (subject, other) = (EntityId::new(), EntityId::new());
        for (resource, owner) in [(1, subject), (2, other)] {
            let admitted = revisions.admit(
                identity(resource),
                &draft(resource, resource, owner),
                binding(),
                Ok(()),
            );
            assert!(admitted.is_ok());
        }
        assert_eq!(revisions.erase_subject(subject), 1);
        assert_eq!(revisions.erase_subject(subject), 0);
        let kept = |request| {
            revisions
                .requests
                .get(&identity(request))
                .map(|(_, digest)| *digest)
        };
        assert_eq!(kept(1), Some(ERASED_GATEWAY_REVISION_REQUEST_DIGEST));
        assert_eq!(kept(2), Some([3; 32]));
    }

    #[test]
    fn erasure_keeps_no_content_derived_bytes() {
        let mut store = MemoryStore::new();
        let mut revisions = MemoryGatewayRevisionsV1::default();
        let draft = GatewayRevisionDraftV1::try_new(
            GatewayRevisionIdempotencyV1::new(
                [1; 16],
                GatewayRevisionKindV1::Preference,
                [2; 32],
                [3; 32],
            ),
            [4; 16],
            None,
            EntityId::new(),
            [5; 32],
            vec![6],
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string())));
        let key = draft.key();
        let record = draft.to_record(pos_core::GatewayModeBindingRecordV1::new(
            pos_core::GatewayModeProfileRefV1::try_new("gateway-mode-local-v1", [7; 32])
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string()))),
            NonZeroU64::MIN,
        ));
        revisions
            .states
            .insert(key, GatewayRevisionStateV1::Present(record.clone()));
        revisions.requests.insert(
            ([1; 16], GatewayRevisionKindV1::Preference, [2; 32]),
            (key, [3; 32]),
        );
        store.gateway_revisions = revisions;
        assert_eq!(
            store
                .erase_gateway_revision(GatewayRevisionErasureHostV1::new().authorize_erasure(key)),
            Ok(Some(*record.tombstone()))
        );
        assert_eq!(
            store.gateway_revisions.states.get(&key),
            Some(&GatewayRevisionStateV1::Erased(*record.tombstone()))
        );
        assert!(store
            .gateway_revisions
            .requests
            .values()
            .all(|(_, digest)| *digest == ERASED_GATEWAY_REVISION_REQUEST_DIGEST));
    }
}

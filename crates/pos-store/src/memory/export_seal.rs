//! `MemoryStore` adapter for export seals.
//!
//! Seals are a process-local map of this adapter instance. Erasure drops a
//! seal's content and keeps its row, which still names the subject.

use std::collections::BTreeMap;

use pos_core::{
    ensure_export_seal_capacity_v1, export_seal_erasure_ids_v1, gateway_revision_erasure_keys_v1,
    EntityId, ErasedSubjectContentV1, ExportSealDraftV1, ExportSealErasurePermitV1,
    ExportSealErrorV1, ExportSealPortV1, ExportSealStateV1, GatewayRevisionErasurePermitV1,
};
use zeroize::Zeroizing;

use super::MemoryStore;
use crate::resident_keys::person::ensure_sealed_export_seal;

/// Every export seal of one adapter instance, by seal ID.
#[derive(Debug, Default)]
pub(super) struct MemoryExportSealsV1 {
    seals: BTreeMap<[u8; 16], (EntityId, ExportSealStateV1)>,
}

impl MemoryExportSealsV1 {
    /// The IDs of the seals of `subject`, ascending, erased ones included.
    fn subject_ids(&self, subject: EntityId) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.seals
            .iter()
            .filter(move |(_, (holder, _))| *holder == subject)
            .map(|(seal_id, _)| *seal_id)
    }

    /// Take the content of every seal of `subject`.
    pub(super) fn erase_subject(&mut self, subject: EntityId) {
        self.seals
            .values_mut()
            .filter(|(holder, _)| *holder == subject)
            .for_each(|(_, state)| *state = ExportSealStateV1::Erased);
    }

    /// Take the content of seal `seal_id`; whether the store holds the seal.
    fn erase(&mut self, seal_id: [u8; 16]) -> bool {
        self.seals
            .get_mut(&seal_id)
            .map(|(_, state)| *state = ExportSealStateV1::Erased)
            .is_some()
    }
}

impl ExportSealPortV1 for MemoryStore {
    fn commit_export_seal(&mut self, draft: ExportSealDraftV1) -> Result<(), ExportSealErrorV1> {
        let registry = self.key_registry.clone().unwrap_or_default();
        let seals = &mut self.gateway_revisions.seals;
        let absent = if seals.seals.contains_key(&draft.seal_id()) {
            Err(ExportSealErrorV1::SealExists)
        } else {
            Ok(())
        };
        absent
            .and_then(|()| ensure_sealed_export_seal(&registry, &draft))
            .and_then(|()| {
                ensure_export_seal_capacity_v1(seals.subject_ids(draft.subject()).count())
            })
            .map(|()| {
                let content = Zeroizing::new(draft.content().to_vec());
                let state = ExportSealStateV1::Present(content);
                seals
                    .seals
                    .insert(draft.seal_id(), (draft.subject(), state));
            })
    }

    fn load_export_seal_of(
        &self,
        seal_id: [u8; 16],
        subject: EntityId,
    ) -> Result<Option<ExportSealStateV1>, ExportSealErrorV1> {
        Ok(self
            .gateway_revisions
            .seals
            .seals
            .get(&seal_id)
            .filter(|(holder, _)| *holder == subject)
            .map(|(_, state)| state.clone()))
    }

    fn export_seals_of_subject(
        &self,
        subject: EntityId,
        maximum: usize,
    ) -> Result<Vec<[u8; 16]>, ExportSealErrorV1> {
        Ok(self
            .gateway_revisions
            .seals
            .subject_ids(subject)
            .take(maximum.saturating_add(1))
            .collect())
    }

    fn erase_subject_content(
        &mut self,
        revisions: Vec<GatewayRevisionErasurePermitV1>,
        seals: Vec<ExportSealErasurePermitV1>,
    ) -> Result<ErasedSubjectContentV1, ExportSealErrorV1> {
        gateway_revision_erasure_keys_v1(&revisions)
            .map_err(ExportSealErrorV1::from)
            .and_then(|keys| export_seal_erasure_ids_v1(&seals).map(|ids| (keys, ids)))
            .map(|(keys, ids)| ErasedSubjectContentV1 {
                revisions: keys
                    .into_iter()
                    .map(|key| self.gateway_revisions.erase(key))
                    .collect(),
                seals: ids
                    .into_iter()
                    .map(|seal_id| self.gateway_revisions.seals.erase(seal_id))
                    .collect(),
            })
    }
}

//! The host's port to Gateway revisions and export seals.
//!
//! A revision or seal commit of a subject is refused while one of the
//! subject's erasure requests holds it at or past its access freeze. The fence
//! is derived from the installed inventory on every commit and stores nothing.
//! The same fence refuses a new Timeline of the subject while their person key
//! is still there.
//!
//! A store keeps the content of each revision and seal encrypted under its
//! subject's person key. This port encrypts new content and opens a stored
//! row. A row whose key is not active reads as erased here and only here: the
//! store still holds the row, so an erasure deletes its content.

use std::cell::Cell;

use pos_core::{
    EntityId, ErasedSubjectContentV1, ErasureErrorV1, ErasureLifecycleV1, ExportSealDraftV1,
    ExportSealErasurePermitV1, ExportSealErrorV1, ExportSealPortV1, ExportSealStateV1,
    GatewayRevisionCommitV1, GatewayRevisionDraftV1, GatewayRevisionErasurePermitV1,
    GatewayRevisionErrorV1, GatewayRevisionKeyV1, GatewayRevisionPortV1, GatewayRevisionRecordV1,
    GatewayRevisionStateV1, GatewayRevisionTombstoneV1, KeyIdentityV1, KeyRoleV1, OwnerIdV1,
    PersonRowKeyV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyFilePortV1,
    ResidentKeyStateV1, ResidentPersonRowErrorV1, ResidentPersonRowKeyV1, MAX_EXPORT_SEAL_BYTES,
};
use pos_crypto::person_record::PersonRowV1;
use pos_crypto::subject_key::subject_owner_id;
use zeroize::Zeroizing;

use super::{
    person_data::person_keys_destroyed, ErasureCommandSenderV1, ErasureHostErrorV1,
    LocalErasurePreparationV1,
};
use crate::erasure_authority_view::ErasureAuthorityReadViewV1;

/// A person and epoch with the key id of their person key, none for a key
/// that is not active.
type LookedUpKeyV1 = ((EntityId, u64), Option<[u8; 16]>);

/// The revision and export seal port of one sender.
///
/// Every call is the owned store's, with the content encrypted and opened on
/// the way, and a commit first asks the Local erasure authority whether the
/// subject is fenced. A host without a Local composition has no fence.
pub(super) struct FencedRevisionPortV1<'sender, 'host> {
    sender: &'sender mut ErasureCommandSenderV1<'host>,
    /// The person key looked up last, so that reading many revisions of one
    /// person scans the key rows once.
    looked_up: Cell<Option<LookedUpKeyV1>>,
}

/// Whether a request in `lifecycle` has frozen its subject's revisions.
const fn is_frozen(lifecycle: ErasureLifecycleV1) -> bool {
    !matches!(
        lifecycle,
        ErasureLifecycleV1::Submitted | ErasureLifecycleV1::Authorized
    )
}

/// Whether a request of `actor`'s subject holds it at or past its freeze on
/// `view`.
fn subject_fenced(
    preparation: &dyn LocalErasurePreparationV1,
    view: &dyn ErasureAuthorityReadViewV1,
    actor: EntityId,
) -> Result<bool, ErasureErrorV1> {
    preparation.actor_subject(view, actor).map(|subject| {
        view.verified_requests().into_iter().any(|state| {
            state.request().subject() == subject
                && is_frozen(state.lifecycle())
                && preparation.holds_subject(view, state)
        })
    })
}

const fn row_failure(error: ResidentPersonRowErrorV1) -> GatewayRevisionErrorV1 {
    match error {
        ResidentPersonRowErrorV1::Refused => GatewayRevisionErrorV1::InvalidRecord,
        ResidentPersonRowErrorV1::Unavailable => GatewayRevisionErrorV1::Unavailable,
    }
}

impl<'sender, 'host> FencedRevisionPortV1<'sender, 'host> {
    pub(super) const fn new(sender: &'sender mut ErasureCommandSenderV1<'host>) -> Self {
        Self {
            sender,
            looked_up: Cell::new(None),
        }
    }

    fn store(&mut self) -> &mut dyn GatewayRevisionPortV1 {
        self.sender.host.store.host_store()
    }

    fn seals(&mut self) -> &mut dyn ExportSealPortV1 {
        self.sender.host.store.host_store()
    }

    fn key_file(&self) -> Result<&dyn ResidentKeyFilePortV1, GatewayRevisionErrorV1> {
        self.sender
            .host
            .resident_key_file
            .as_deref()
            .ok_or(GatewayRevisionErrorV1::Unavailable)
    }

    /// The key id and epoch of `subject`'s active person key.
    fn writing_key(
        &mut self,
        subject: EntityId,
    ) -> Result<([u8; 16], u64), GatewayRevisionErrorV1> {
        self.sender
            .host
            .store
            .host_store()
            .resident_key_store()
            .resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
            .or(Err(GatewayRevisionErrorV1::Unavailable))
            .and_then(|rows| {
                rows.into_iter()
                    .find_map(|row| match row.assignment {
                        ResidentKeyAssignmentV1::PersonData { person, epoch }
                            if person == subject =>
                        {
                            Some((row.key_id, epoch))
                        }
                        _ => None,
                    })
                    .ok_or(GatewayRevisionErrorV1::PersonKeyNotActive)
            })
    }

    /// `content` as the row that `named` names, encrypted under `person`'s
    /// active person key. A host without a key file has no key that it can
    /// write with.
    fn sealed_row(
        &mut self,
        person: EntityId,
        named: PersonRowKeyV1,
        content: &[u8],
    ) -> Result<Vec<u8>, GatewayRevisionErrorV1> {
        let (key_id, epoch) = self.writing_key(person)?;
        let row = ResidentPersonRowKeyV1 {
            key_id,
            person,
            epoch,
            revision: named,
        };
        self.key_file()
            .or(Err(GatewayRevisionErrorV1::PersonKeyNotActive))?
            .seal_person_row(&row, content)
            .map_err(row_failure)
    }

    /// `draft` with its content encrypted under its subject's active person
    /// key.
    fn sealed(
        &mut self,
        draft: GatewayRevisionDraftV1,
    ) -> Result<GatewayRevisionDraftV1, GatewayRevisionErrorV1> {
        self.sealed_row(draft.subject(), draft.key().into(), draft.content())
            .and_then(|sealed| draft.with_content(sealed))
    }

    /// `draft` with its content encrypted under its subject's active person
    /// key, refused when it is too large to be encrypted into a seal row.
    fn sealed_seal(
        &mut self,
        draft: ExportSealDraftV1,
    ) -> Result<ExportSealDraftV1, ExportSealErrorV1> {
        if draft.content().len() > MAX_EXPORT_SEAL_BYTES {
            return Err(ExportSealErrorV1::InvalidRecord);
        }
        let named = PersonRowKeyV1::ExportSeal(draft.seal_id());
        self.sealed_row(draft.subject(), named, draft.content())
            .map_err(ExportSealErrorV1::from)
            .and_then(|sealed| draft.with_content(sealed))
    }

    /// The key id of `person`'s key of `epoch`, none once it is not active.
    fn active_key(
        &self,
        person: EntityId,
        epoch: u64,
    ) -> Result<Option<[u8; 16]>, GatewayRevisionErrorV1> {
        self.looked_up
            .get()
            .filter(|(of, _)| *of == (person, epoch))
            .map_or_else(|| self.look_up_key(person, epoch), |(_, key_id)| Ok(key_id))
    }

    fn look_up_key(
        &self,
        person: EntityId,
        epoch: u64,
    ) -> Result<Option<[u8; 16]>, GatewayRevisionErrorV1> {
        subject_owner_id(person)
            .ok()
            .and_then(|owner| OwnerIdV1::new(owner).ok())
            .ok_or(GatewayRevisionErrorV1::InvalidRecord)
            .and_then(|owner| {
                let identity = KeyIdentityV1::new(owner, KeyRoleV1::SubjectDataEncryption, epoch);
                self.sender
                    .host
                    .store
                    .host_store_ref()
                    .resident_person_key(identity)
                    .or(Err(GatewayRevisionErrorV1::Unavailable))
            })
            // A stored row names a key that the store has no row for only if
            // the store is damaged.
            .and_then(|row| row.ok_or(GatewayRevisionErrorV1::InvalidRecord))
            .map(|row| {
                let key_id = (row.state == ResidentKeyStateV1::Active).then_some(row.key_id);
                self.looked_up.set(Some(((person, epoch), key_id)));
                key_id
            })
    }

    /// The state as it reads: a stored row opened under its key, and its
    /// tombstone once that key is not active.
    fn opened(
        &self,
        state: GatewayRevisionStateV1,
    ) -> Result<GatewayRevisionStateV1, GatewayRevisionErrorV1> {
        match state {
            GatewayRevisionStateV1::Present(record) => self.opened_record(record),
            erased @ GatewayRevisionStateV1::Erased(_) => Ok(erased),
        }
    }

    fn opened_record(
        &self,
        record: GatewayRevisionRecordV1,
    ) -> Result<GatewayRevisionStateV1, GatewayRevisionErrorV1> {
        let tombstone = *record.tombstone();
        let named = tombstone.key().into();
        self.opened_row(tombstone.subject(), named, record.content())
            .map(|content| {
                content.map_or_else(
                    || GatewayRevisionStateV1::Erased(tombstone),
                    |content| GatewayRevisionStateV1::Present(record.with_content(content)),
                )
            })
    }

    /// The seal of `person` as it reads: its row opened under its key, and
    /// erased once that key is not active.
    fn opened_seal(
        &self,
        person: EntityId,
        seal_id: [u8; 16],
        state: ExportSealStateV1,
    ) -> Result<ExportSealStateV1, ExportSealErrorV1> {
        match state {
            ExportSealStateV1::Present(row) => self
                .opened_row(person, PersonRowKeyV1::ExportSeal(seal_id), &row)
                .map(|content| {
                    content.map_or(ExportSealStateV1::Erased, ExportSealStateV1::Present)
                })
                .map_err(ExportSealErrorV1::from),
            ExportSealStateV1::Erased => Ok(ExportSealStateV1::Erased),
        }
    }

    /// The content of the stored row `sealed` that `named` names, none once
    /// the key of its epoch is not active.
    fn opened_row(
        &self,
        person: EntityId,
        named: PersonRowKeyV1,
        sealed: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, GatewayRevisionErrorV1> {
        self.reading_key(person, named, sealed).and_then(|key| {
            key.map(|key| {
                self.key_file()
                    .and_then(|file| file.open_person_row(&key, sealed).map_err(row_failure))
            })
            .transpose()
        })
    }

    /// The key that opens the stored row `sealed`, none once that key is not
    /// active.
    fn reading_key(
        &self,
        person: EntityId,
        named: PersonRowKeyV1,
        sealed: &[u8],
    ) -> Result<Option<ResidentPersonRowKeyV1>, GatewayRevisionErrorV1> {
        PersonRowV1::from_bytes(sealed)
            .or(Err(GatewayRevisionErrorV1::InvalidRecord))
            .and_then(|row| {
                let epoch = row.epoch();
                self.active_key(person, epoch).map(|key_id| {
                    key_id.map(|key_id| ResidentPersonRowKeyV1 {
                        key_id,
                        person,
                        epoch,
                        revision: named,
                    })
                })
            })
    }

    /// The store's commit of `draft`, encrypted first unless its request is
    /// recorded: a replay writes nothing.
    fn commit_sealed(
        &mut self,
        draft: GatewayRevisionDraftV1,
    ) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        let content = Zeroizing::new(draft.content().to_vec());
        self.store()
            .gateway_revision_of_request(&draft)
            .and_then(|recorded| {
                if recorded.is_some() {
                    Ok(draft)
                } else {
                    self.sealed(draft)
                }
            })
            .and_then(|draft| self.store().commit_gateway_revision(draft))
            .and_then(|commit| match commit {
                GatewayRevisionCommitV1::Committed(record) => Ok(
                    GatewayRevisionCommitV1::Committed(record.with_content(content)),
                ),
                GatewayRevisionCommitV1::Replayed(state) => {
                    self.opened(state).map(GatewayRevisionCommitV1::Replayed)
                }
            })
    }

    /// The state of the draft's recorded request. Another subject's revision
    /// is not opened and reads as its tombstone.
    fn recorded(
        &mut self,
        draft: &GatewayRevisionDraftV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        self.store()
            .gateway_revision_of_request(draft)
            .and_then(|stored| {
                stored
                    .map(|state| {
                        let tombstone = *state.tombstone();
                        if tombstone.subject() == draft.subject() {
                            self.opened(state)
                        } else {
                            Ok(GatewayRevisionStateV1::Erased(tombstone))
                        }
                    })
                    .transpose()
            })
    }

    /// The fence on `actor`'s subject: `SubjectFrozen` when it holds, and
    /// `Unavailable` when it cannot be read. Only a Local composition binds
    /// a submission, and only it admits erasure requests of a Gateway
    /// subject, so a host without one has no fence.
    fn refuse_when_fenced(&mut self, actor: EntityId) -> Result<(), GatewayRevisionErrorV1> {
        let Some(preparation) = self
            .sender
            .host
            .local_submission
            .as_ref()
            .map(|binding| binding.preparation.clone())
        else {
            return Ok(());
        };
        match self.sender.subject_fence(preparation.as_ref(), actor) {
            Ok(false) => Ok(()),
            Ok(true) => Err(GatewayRevisionErrorV1::SubjectFrozen),
            Err(_) => Err(GatewayRevisionErrorV1::Unavailable),
        }
    }
}

impl ErasureCommandSenderV1<'_> {
    /// The fence read for `actor`'s subject. An installed inventory with no
    /// request at or past its freeze cannot fence anyone, so no authority
    /// view is built for it.
    fn subject_fence(
        &mut self,
        preparation: &dyn LocalErasurePreparationV1,
        actor: EntityId,
    ) -> Result<bool, ErasureHostErrorV1> {
        let (_, _, installed) = self.host.ready_state()?;
        if !installed.states().any(|state| is_frozen(state.lifecycle())) {
            return Ok(false);
        }
        self.with_local_view(installed, |view| subject_fenced(preparation, view, actor))
    }

    /// `Conflict` from the freeze of `owner`'s erasure until their person key
    /// is destroyed: a new Timeline would take that key and be lost with it.
    /// Only a Local composition admits an erasure of a Gateway subject.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] as above, else the payload-free error
    /// of a fence or key registry that cannot be read.
    pub(super) fn refuse_fenced_owner(
        &mut self,
        owner: EntityId,
    ) -> Result<(), ErasureHostErrorV1> {
        self.host
            .local_submission
            .as_ref()
            .map(|binding| binding.preparation.clone())
            .map_or(Ok(false), |preparation| {
                self.subject_fence(preparation.as_ref(), owner)
            })
            .and_then(|fenced| {
                if fenced {
                    self.host
                        .store
                        .host_store_ref()
                        .load_key_registry()
                        .ok()
                        .ok_or(ErasureHostErrorV1::AdapterFailure)
                        .map(|registry| person_keys_destroyed(registry.as_ref(), owner))
                } else {
                    Ok(true)
                }
            })
            .and_then(|open| open.then_some(()).ok_or(ErasureHostErrorV1::Conflict))
    }
}

impl GatewayRevisionPortV1 for FencedRevisionPortV1<'_, '_> {
    fn commit_gateway_revision(
        &mut self,
        draft: GatewayRevisionDraftV1,
    ) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        self.refuse_when_fenced(draft.subject())?;
        self.commit_sealed(draft)
    }

    fn gateway_revision_of_request(
        &mut self,
        draft: &GatewayRevisionDraftV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        self.refuse_when_fenced(draft.subject())?;
        self.recorded(draft)
    }

    fn load_gateway_revision(
        &self,
        key: GatewayRevisionKeyV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        self.sender
            .host
            .store
            .host_store_ref()
            .load_gateway_revision(key)
            .and_then(|state| state.map(|state| self.opened(state)).transpose())
    }

    fn load_gateway_revision_of(
        &self,
        key: GatewayRevisionKeyV1,
        subject: EntityId,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        self.sender
            .host
            .store
            .host_store_ref()
            .load_gateway_revision_of(key, subject)
            .and_then(|state| state.map(|state| self.opened(state)).transpose())
    }

    fn gateway_revisions_of_subject(
        &self,
        subject: EntityId,
        maximum: usize,
    ) -> Result<Vec<GatewayRevisionKeyV1>, GatewayRevisionErrorV1> {
        self.sender
            .host
            .store
            .host_store_ref()
            .gateway_revisions_of_subject(subject, maximum)
    }

    fn erase_gateway_revision(
        &mut self,
        permit: GatewayRevisionErasurePermitV1,
    ) -> Result<Option<GatewayRevisionTombstoneV1>, GatewayRevisionErrorV1> {
        self.store().erase_gateway_revision(permit)
    }

    fn erase_gateway_revisions(
        &mut self,
        permits: Vec<GatewayRevisionErasurePermitV1>,
    ) -> Result<Vec<Option<GatewayRevisionTombstoneV1>>, GatewayRevisionErrorV1> {
        self.store().erase_gateway_revisions(permits)
    }
}

/// A seal commit is fenced as a revision commit is.
impl ExportSealPortV1 for FencedRevisionPortV1<'_, '_> {
    fn commit_export_seal(&mut self, draft: ExportSealDraftV1) -> Result<(), ExportSealErrorV1> {
        self.refuse_when_fenced(draft.subject())
            .map_err(ExportSealErrorV1::from)
            .and_then(|()| self.sealed_seal(draft))
            .and_then(|draft| self.seals().commit_export_seal(draft))
    }

    fn load_export_seal_of(
        &self,
        seal_id: [u8; 16],
        subject: EntityId,
    ) -> Result<Option<ExportSealStateV1>, ExportSealErrorV1> {
        self.sender
            .host
            .store
            .host_store_ref()
            .load_export_seal_of(seal_id, subject)
            .and_then(|state| {
                state
                    .map(|state| self.opened_seal(subject, seal_id, state))
                    .transpose()
            })
    }

    fn export_seals_of_subject(
        &self,
        subject: EntityId,
        maximum: usize,
    ) -> Result<Vec<[u8; 16]>, ExportSealErrorV1> {
        self.sender
            .host
            .store
            .host_store_ref()
            .export_seals_of_subject(subject, maximum)
    }

    fn erase_subject_content(
        &mut self,
        revisions: Vec<GatewayRevisionErasurePermitV1>,
        seals: Vec<ExportSealErasurePermitV1>,
    ) -> Result<ErasedSubjectContentV1, ExportSealErrorV1> {
        self.seals().erase_subject_content(revisions, seals)
    }
}

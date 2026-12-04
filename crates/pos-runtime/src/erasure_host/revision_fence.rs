//! The fence on Gateway revision commits at erasure freeze.
//!
//! A revision commit of a subject is refused while one of the subject's
//! erasure requests holds it at or past its access freeze. The fence is
//! derived from the installed inventory on every commit and stores nothing.

use pos_core::{
    EntityId, ErasureErrorV1, ErasureLifecycleV1, GatewayRevisionCommitV1, GatewayRevisionDraftV1,
    GatewayRevisionErasurePermitV1, GatewayRevisionErrorV1, GatewayRevisionKeyV1,
    GatewayRevisionPortV1, GatewayRevisionStateV1, GatewayRevisionTombstoneV1,
};

use super::{ErasureCommandSenderV1, LocalErasurePreparationV1};
use crate::erasure_authority_view::ErasureAuthorityReadViewV1;

/// The revision port of one sender: every call is the owned store's, but a
/// commit first asks the Local erasure authority whether the subject is
/// fenced. A host without a Local composition has no fence.
pub(super) struct FencedRevisionPortV1<'sender, 'host> {
    pub(super) sender: &'sender mut ErasureCommandSenderV1<'host>,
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

impl FencedRevisionPortV1<'_, '_> {
    fn store(&mut self) -> &mut dyn GatewayRevisionPortV1 {
        self.sender.host.store.host_store()
    }

    /// The fence on `actor`'s subject: `SubjectFrozen` when it holds, and
    /// `Unavailable` when it cannot be read.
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
        let fenced = self
            .sender
            .host
            .ready_state()
            .and_then(|(_, _, installed)| {
                self.sender.with_local_view(installed, |view| {
                    subject_fenced(preparation.as_ref(), view, actor)
                })
            })
            .map_err(|_| GatewayRevisionErrorV1::Unavailable)?;
        if fenced {
            Err(GatewayRevisionErrorV1::SubjectFrozen)
        } else {
            Ok(())
        }
    }
}

impl GatewayRevisionPortV1 for FencedRevisionPortV1<'_, '_> {
    fn commit_gateway_revision(
        &mut self,
        draft: GatewayRevisionDraftV1,
    ) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        self.refuse_when_fenced(draft.subject())?;
        self.store().commit_gateway_revision(draft)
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

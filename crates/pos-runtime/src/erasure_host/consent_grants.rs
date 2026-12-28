//! The host's commands for recording consent grants: the store's one grant
//! append, and whether any erasure is still running.

use pos_core::{
    ConsentGrantAppendV1, ConsentGrantBuildV1, ConsentGrantSignV1, ErasureProtectedOperationV1,
    Event,
};

use super::{ErasureCommandSenderV1, ErasureHostErrorV1};

impl ErasureCommandSenderV1<'_> {
    /// Append one consent grant under its consent Timeline's fence.
    ///
    /// `build` and `sign` run inside the store's transaction and must not
    /// call the host.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale sender, a refused fence,
    /// and every refusal of
    /// [`pos_core::ConsentGrantAppendPortV1::append_consent_grant`].
    pub fn append_consent_grant(
        &mut self,
        grant: &ConsentGrantAppendV1<'_>,
        build: &mut ConsentGrantBuildV1<'_>,
        sign: &mut ConsentGrantSignV1<'_>,
    ) -> Result<Event, ErasureHostErrorV1> {
        self.host.with_store_fence(
            self.generation,
            grant.timeline,
            ErasureProtectedOperationV1::Append,
            |store| store.append_consent_grant(grant, build, sign),
        )
    }

    /// Whether any installed erasure request still holds its subject.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::AuthorizationDenied`] for a host without a
    /// submission authority, which can't say who is held, and the
    /// payload-free errors of a stale sender and of an authority view that
    /// cannot be built.
    pub fn erasure_is_running(&mut self) -> Result<bool, ErasureHostErrorV1> {
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| {
                self.host
                    .local_submission
                    .as_ref()
                    .map(|binding| binding.preparation.clone())
                    .ok_or(ErasureHostErrorV1::AuthorizationDenied)
            })
            .and_then(|preparation| {
                self.host
                    .ready_state()
                    .map(|(_, _, installed)| (preparation, installed))
            })
            .and_then(|(preparation, installed)| {
                self.with_local_view(installed, |view| {
                    Ok(view
                        .verified_requests()
                        .into_iter()
                        .any(|state| preparation.holds_subject(view, state)))
                })
            })
    }
}

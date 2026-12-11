//! The Gateway's fenced consent history read through the host store.

use super::{ErasureHostErrorV1, ErasureReadSenderV1};
use pos_core::{store::EventStore, ConsentAuthority, ConsentAuthorityErrorV1};
use std::time::Duration;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// Why a read inside the consent snapshot did not produce its value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentSnapshotReadErrorV1<E> {
    /// The sender is stale.
    Host(ErasureHostErrorV1),
    /// The authority refused before the read ran, or was quarantined during it.
    Authority(ConsentAuthorityErrorV1),
    /// The read ran inside the snapshot and failed.
    Read(E),
}

/// The store side of the fenced consent snapshot.
pub(super) trait ConsentSnapshotPortV1 {
    /// Run `read` once inside the authority's fenced snapshot, or refuse
    /// without running it.
    fn in_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
        read: &mut dyn FnMut(&dyn EventStore),
    ) -> Result<(), ConsentAuthorityErrorV1>;

    /// Open the fenced snapshot and leave it open, or refuse without opening it.
    fn begin_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), ConsentAuthorityErrorV1>;

    /// Close the snapshot opened by [`Self::begin_consent_snapshot`].
    fn end_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1>;

    /// Fence the authority on a read transaction already open on the store.
    fn require_consent_in_open_transaction(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1>;
}

#[cfg(not(all(target_os = "linux", any(test, feature = "test-support"))))]
const fn unused_backoff(_: &mut dyn FnMut(Duration)) {}

impl ConsentSnapshotPortV1 for pos_store::sqlite::SqliteStore {
    fn in_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
        read: &mut dyn FnMut(&dyn EventStore),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        {
            use pos_store::sqlite::consent_authority_fence::{
                read_in_consent_snapshot, ConsentSnapshotErrorV1,
            };
            read_in_consent_snapshot(self, authority, sleep, |_| {
                read(self);
                Ok(())
            })
            .map_err(|refused| match refused {
                ConsentSnapshotErrorV1::Authority(refusal)
                | ConsentSnapshotErrorV1::Read(refusal) => refusal,
            })
        }
        #[cfg(not(all(target_os = "linux", any(test, feature = "test-support"))))]
        {
            unused_backoff(sleep);
            authority.require_serving().map(|()| read(self))
        }
    }

    fn begin_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        {
            pos_store::sqlite::consent_authority_fence::begin_consent_snapshot(
                self, authority, sleep,
            )
        }
        #[cfg(not(all(target_os = "linux", any(test, feature = "test-support"))))]
        {
            let _unused_backoff = sleep;
            authority.require_serving()
        }
    }

    fn end_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        {
            pos_store::sqlite::consent_authority_fence::end_consent_snapshot(self, authority)
        }
        #[cfg(not(all(target_os = "linux", any(test, feature = "test-support"))))]
        {
            authority.require_serving()
        }
    }

    fn require_consent_in_open_transaction(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        {
            pos_store::sqlite::consent_authority_fence::require_consent_in_open_transaction(
                self, authority,
            )
        }
        #[cfg(not(all(target_os = "linux", any(test, feature = "test-support"))))]
        {
            authority.require_serving()
        }
    }
}

/// The memory adapter has no lease row, so only the authority's own state fences it.
impl ConsentSnapshotPortV1 for pos_store::memory::MemoryStore {
    fn in_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        _sleep: &mut dyn FnMut(Duration),
        read: &mut dyn FnMut(&dyn EventStore),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        authority.require_serving().map(|()| read(self))
    }

    fn begin_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        _sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        authority.require_serving()
    }

    fn end_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        authority.require_serving()
    }

    fn require_consent_in_open_transaction(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        authority.require_serving()
    }
}

impl ErasureReadSenderV1<'_> {
    /// Run `read` against the host store inside the consent authority's fenced
    /// read snapshot, under the current inventory generation.
    ///
    /// # Errors
    /// Returns a stale-generation error, the authority's refusal (`Busy`
    /// leaves it serving; `LeaseFenced` and `Quarantined` mean it is
    /// quarantined), or the failure of `read`.
    pub fn read_in_consent_snapshot<T, E>(
        &mut self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
        read: impl FnOnce(&dyn EventStore) -> Result<T, E>,
    ) -> Result<T, ConsentSnapshotReadErrorV1<E>> {
        let mut read = Some(read);
        let mut value = None;
        self.host
            .ensure_generation(self.generation)
            .map_err(ConsentSnapshotReadErrorV1::Host)
            .and_then(|()| {
                self.host
                    .store
                    .host_store_ref()
                    .in_consent_snapshot(authority, sleep, &mut |store| {
                        value = read.take().map(|read| read(store));
                    })
                    .map_err(ConsentSnapshotReadErrorV1::Authority)
            })
            .and_then(|()| {
                value
                    .ok_or(ConsentSnapshotReadErrorV1::Authority(
                        ConsentAuthorityErrorV1::Quarantined,
                    ))
                    .and_then(|result| result.map_err(ConsentSnapshotReadErrorV1::Read))
            })
    }
}

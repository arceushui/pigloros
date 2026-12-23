//! One opened owner root, closed on every path.

use pos_owner_adapter::root::{OwnerRootPathsV1, OwnerRootV1};

use crate::command::{store_location, Request};
use crate::env::Env;
use crate::error::CliError;

/// The owner root a command works on.
pub struct Session {
    root: OwnerRootV1,
}

impl Session {
    /// Compose the owner root over the installed store of `request`, run `operation`
    /// on it, and close the root whatever the operation returns.
    ///
    /// The operation's failure wins over a failed close.
    ///
    /// # Errors
    /// Returns `StateDirectoryUnavailable` or `InvalidStorePath` before anything
    /// is opened, the root's refusal when it does not compose (an uninstalled
    /// store among them), the operation's failure, or `StoreUnavailable` when the
    /// close is not proven.
    pub fn with<E: Env, T>(
        env: &mut E,
        request: &Request,
        operation: impl FnOnce(&mut E, &mut Self) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        let state = env.state_directory()?;
        let (directory, name) = store_location(&request.store)?;
        let root = OwnerRootV1::compose(&OwnerRootPathsV1 {
            state_directory: &state,
            database_directory: &directory,
            main_basename: name,
        })?;
        let mut session = Self { root };
        let result = operation(env, &mut session);
        let closed = session.root.close().map_err(CliError::from);
        result.and_then(|value| closed.map(|()| value))
    }

    /// The advisory check before a ceremony for an operation that appends, so
    /// that a changed store mode costs no PIN entry or touch. The append itself
    /// stays the authority.
    ///
    /// # Errors
    /// Returns `StoreUnavailable` when the store's mode profile changed, then
    /// for the rest of the session, or when the binding cannot be read.
    pub fn follow_mode_binding(&mut self) -> Result<(), CliError> {
        self.root
            .seams()
            .store
            .follow_mode_binding()
            .then_some(())
            .ok_or(CliError::StoreUnavailable)
    }

    /// The owner root: its seams, its lock and its signing identity.
    pub const fn root(&mut self) -> &mut OwnerRootV1 {
        &mut self.root
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

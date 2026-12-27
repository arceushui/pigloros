//! The empty counterfactual state of a build without the counterfactual executor.
//!
//! It holds types only: such a build has no rebuild and no worker.

/// The Gateway keeps no counterfactual state here.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CounterfactualStateV1;

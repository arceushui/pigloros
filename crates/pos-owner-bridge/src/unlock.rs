use crate::{OwnerError, PrfOutput};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindingUpdate {
    pub sign_count: u32,
    pub backup_state: bool,
}

pub trait UnlockPort {
    type Pending;
    type Session;

    /// # Errors
    ///
    /// Returns the adapter failure.
    fn open_pending(&mut self, prf: PrfOutput<'_>) -> Result<Self::Pending, OwnerError>;

    /// # Errors
    ///
    /// Returns the adapter failure; no root is released.
    fn persist_binding_update(&mut self, update: &BindingUpdate) -> Result<(), OwnerError>;

    fn release(&mut self, pending: Self::Pending) -> Self::Session;
}

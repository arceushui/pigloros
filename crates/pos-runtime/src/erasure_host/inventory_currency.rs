//! Keeping the installed inventory current when another process commits to the store.

use super::{map_erasure_error, ErasureExecutionHostV1, ErasureHostErrorV1, HostStateV1};
use pos_core::{ErasureErrorV1, ErasureProtectedEffectIntervalV1, ErasureReferenceV1};

impl ErasureExecutionHostV1 {
    /// Re-install the inventory when another participant moved the store's
    /// baseline, or when an earlier re-install was refused as busy and left
    /// the host closed with its authority.
    ///
    /// # Errors
    /// Returns `RecoveryUnavailable` for a baseline question refused as busy,
    /// which leaves the host ready, and for a re-install refused as busy, which
    /// leaves it closed for the next sender to retry. Any other failure of the
    /// question or the re-install poisons the host.
    pub(super) fn refresh_inventory_if_moved(&mut self) -> Result<(), ErasureHostErrorV1> {
        match self.state {
            HostStateV1::Closed if self.authority.is_some() => self.reinstall_inventory(),
            HostStateV1::Poisoned | HostStateV1::Closed => Ok(()),
            HostStateV1::Ready { .. } => match self.store.host_store().inventory_baseline_moved() {
                Ok(false) => Ok(()),
                Ok(true) => self.reinstall_inventory(),
                Err(ErasureHostErrorV1::RecoveryUnavailable) => {
                    Err(ErasureHostErrorV1::RecoveryUnavailable)
                }
                Err(_) => {
                    self.poison();
                    Err(ErasureHostErrorV1::RecoveryUnavailable)
                }
            },
        }
    }

    /// The generation of the installed inventory, current with the store.
    ///
    /// # Errors
    /// Returns the refusal of the refresh, or `RecoveryUnavailable` while closed.
    pub(super) fn current_generation(&mut self) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        self.refresh_inventory_if_moved()
            .and_then(|()| self.ready_generation())
    }

    pub(super) fn poison_unless_busy(&mut self) {
        if !self.store.host_store().take_store_busy() {
            self.poison();
        }
    }

    fn reinstall_inventory(&mut self) -> Result<(), ErasureHostErrorV1> {
        let limits = self.recovery_limits;
        let inventory = self
            .read_coordinator_inventory(limits)
            .map_err(|error| self.refuse_reinstall(error))?;
        let mut query = super::SingleUseVerifiedInventoryQueryV1(Some(inventory));
        self.install_inventory_with_limits(&mut query, limits)
            .map(drop)
            .map_err(|error| self.settle_failed_install(error))
    }

    fn refuse_reinstall(&mut self, error: ErasureHostErrorV1) -> ErasureHostErrorV1 {
        if self.state == HostStateV1::Poisoned {
            return error;
        }
        if self.store.host_store().take_store_busy() {
            self.state = HostStateV1::Closed;
            self.inventory = None;
            return ErasureHostErrorV1::RecoveryUnavailable;
        }
        self.poison();
        error
    }

    fn settle_failed_install(&mut self, error: ErasureHostErrorV1) -> ErasureHostErrorV1 {
        if matches!(self.state, HostStateV1::Ready { .. }) {
            self.poison();
        }
        error
    }

    /// Begin a protected-effect interval for a sender holding `generation`.
    ///
    /// A begin that finds the baseline moved re-installs the inventory and is
    /// retried once, only when the re-installed generation is the sender's.
    ///
    /// # Errors
    /// Returns `StaleGeneration` when the generation changed or the retried
    /// begin is stale again, which leaves the host ready.
    pub(super) fn begin_current_protected_effect_interval(
        &mut self,
        generation: ErasureReferenceV1,
    ) -> Result<ErasureProtectedEffectIntervalV1, ErasureHostErrorV1> {
        match self.store.host_store().begin_protected_effect_interval() {
            Ok(interval) => Ok(interval),
            Err(ErasureErrorV1::StaleGeneration) => self.begin_after_stale_baseline(generation),
            Err(error) => Err(self.refuse_begin(error)),
        }
    }

    fn begin_after_stale_baseline(
        &mut self,
        generation: ErasureReferenceV1,
    ) -> Result<ErasureProtectedEffectIntervalV1, ErasureHostErrorV1> {
        self.reinstall_inventory()?;
        if self.ready_generation()? != generation {
            return Err(ErasureHostErrorV1::StaleGeneration);
        }
        match self.store.host_store().begin_protected_effect_interval() {
            Ok(interval) => Ok(interval),
            Err(ErasureErrorV1::StaleGeneration) => Err(ErasureHostErrorV1::StaleGeneration),
            Err(error) => Err(self.refuse_begin(error)),
        }
    }

    fn refuse_begin(&mut self, error: ErasureErrorV1) -> ErasureHostErrorV1 {
        if self.store.host_store().take_store_busy() {
            return ErasureHostErrorV1::RecoveryUnavailable;
        }
        self.poison();
        map_erasure_error(error)
    }
}

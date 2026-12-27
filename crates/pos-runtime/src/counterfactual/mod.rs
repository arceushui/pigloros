//! ADR-064 counterfactual coordination owned by the core runtime.
//!
//! The wire contracts (INT1, CFP1, RCF1, SIV1, ...) live in
//! `pos_conformance::counterfactual` and the storage transaction port in
//! `pos_core::counterfactual_store`; this module owns the core
//! `CounterfactualCoordinator` that drives them. Each coordinator slice owns
//! one submodule.

/// Event type reserved for the coordinator-owned checkpoint Event that
/// carries one recomputation Tick's `RCP1`; no stager may draft it.
pub const COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1: &str = "counterfactual.checkpoint";

#[cfg(target_os = "linux")]
pub mod carry;
#[cfg(target_os = "linux")]
pub mod coordinator;
#[cfg(target_os = "linux")]
pub mod declared_generation;
pub mod declared_observation;
#[cfg(target_os = "linux")]
pub mod evidence;
pub mod host_ports;
pub mod intervention_value;
#[cfg(target_os = "linux")]
pub mod registry_stager;
#[cfg(target_os = "linux")]
pub mod request_plan;
#[cfg(target_os = "linux")]
pub mod suffix;
#[cfg(target_os = "linux")]
mod window;

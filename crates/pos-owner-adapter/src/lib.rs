#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

#[cfg(target_os = "linux")]
pub mod ceremony;
#[cfg(target_os = "linux")]
pub mod destruction;
#[cfg(target_os = "linux")]
pub mod enrollment;
// The artifact inventory both adapters read. Its items are crate-only, but in
// a private module Clippy's `redundant_pub_crate` rejects `pub(crate)` and
// `pub(super)` while `pub` trips `unreachable_pub`; public module reachability
// satisfies both, as for pos-crypto's `subject_cbor`.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod inventory;
#[cfg(target_os = "linux")]
pub mod orphan_recovery;
#[cfg(target_os = "linux")]
pub mod root;
#[cfg(target_os = "linux")]
pub mod stores;
#[cfg(target_os = "linux")]
pub mod unlock;

#[cfg(target_os = "linux")]
const RP_ID: &str = "localhost";

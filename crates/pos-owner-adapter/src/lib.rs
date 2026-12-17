#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod ceremony;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod destruction;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod enrollment;
// The artifact inventory both adapters read. Its items are crate-only, but in
// a private module Clippy's `redundant_pub_crate` rejects `pub(crate)` and
// `pub(super)` while `pub` trips `unreachable_pub`; public module reachability
// satisfies both, as for pos-crypto's `subject_cbor`.
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
#[doc(hidden)]
pub mod inventory;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod orphan_recovery;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod root;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod stores;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod unlock;

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
const RP_ID: &str = "localhost";

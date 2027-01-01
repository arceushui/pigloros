#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

pub mod canonical;
pub mod chain;
pub mod community_cipher;
pub mod consent_grant;
pub mod dsse;
pub mod fork_attribution;
pub mod fork_attribution_authority;
pub mod fork_authentication;
pub mod jcs;
pub mod key_roles;
pub mod person_event;
pub mod person_record;
pub mod person_session;
pub mod plugin_execution;
pub mod plugin_manifest;
pub mod plugin_trust;
pub mod preference_weights;
pub mod recipient_export;
pub mod recipient_key;
pub mod resident;
pub mod scheduler_draw;
pub mod signing;
// The strict CBOR reader shared by PTR1, PRV1 and PMF1 is also the reader of
// the community Plugin worker IPC envelopes (`pos-plugin-supervisor`). It is
// public for that one consumer and hidden from the documented API.
#[doc(hidden)]
pub mod strict_cbor;
// The CBOR writer and AEAD/HKDF helpers shared by the subject key wrap and
// ciphertext modules. Its items are crate-only, but in a private module Clippy's
// `redundant_pub_crate` rejects `pub(crate)` and `pub(super)` while `pub` trips
// `unreachable_pub`; public module reachability satisfies both.
#[doc(hidden)]
pub mod subject_cbor;
pub mod subject_ciphertext;
pub mod subject_data;
pub mod subject_field_read;
pub mod subject_key;
pub mod subject_nonce_ledger;
pub mod timeline_erasure;

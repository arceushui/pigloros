//! The ADR-110 E20 Linux owner surface: a native CTAP2 client (Redmine #1475, slice S1).
//!
//! On Linux the owner process is itself the `WebAuthn` client. `client::CtapAuthenticator`
//! implements the bridge's `OwnerAuthenticatorPort` over a CTAPHID `hid::HidTransport` and a
//! `prompt::PinPrompt`: CTAPHID framing, the CTAP2 commands, PIN/UV auth protocol 2 with
//! in-repo AES-256-CBC, `hmac-secret` with the `WebAuthn` PRF salt, the capability check before
//! any credential is created, built-in UV first with the PIN as fallback, and one token per CTAP
//! command. The Linux hidraw transport (`hidraw::HidrawTransport`), the terminal prompt
//! (`tty::TtyPrompt`) and the process hardening (`hardening::harden_process`) are slice S2
//! (Redmine #1476): safe Rust over `rustix`, with the U-tier uhid job as their hosted evidence.
//!
//! The whole crate is `forbid(unsafe_code)` through the workspace lints. The production modules stay
//! behind `test-support` until the Linux activation. `soft::SoftAuthenticator` and
//! `memory::MemoryHid` are the in-process authenticator and device of the P-tier tests and always
//! stay behind it.

#[cfg(any(test, feature = "test-support"))]
pub mod cbc;
// Public module reachability keeps these crate-only helpers compatible with both
// `unreachable_pub` and Clippy's `redundant_pub_crate` lint.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod cbor;
#[cfg(any(test, feature = "test-support"))]
pub mod client;
#[cfg(any(test, feature = "test-support"))]
pub mod ctap;
#[cfg(any(test, feature = "test-support"))]
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod fdwait;
#[cfg(any(test, feature = "test-support"))]
#[cfg(target_os = "linux")]
pub mod hardening;
#[cfg(any(test, feature = "test-support"))]
pub mod hid;
#[cfg(any(test, feature = "test-support"))]
#[cfg(target_os = "linux")]
pub mod hidraw;
#[cfg(any(test, feature = "test-support"))]
pub mod info;
#[cfg(any(test, feature = "test-support"))]
pub mod memory;
#[cfg(any(test, feature = "test-support"))]
pub mod pin;
#[cfg(any(test, feature = "test-support"))]
pub mod prompt;
#[cfg(any(test, feature = "test-support"))]
pub mod soft;
#[cfg(any(test, feature = "test-support"))]
#[cfg(target_os = "linux")]
pub mod tty;
#[cfg(test)]
#[doc(hidden)]
pub mod vectors;
#[cfg(any(test, feature = "test-support"))]
pub mod webauthn;

#[cfg(any(test, feature = "test-support"))]
pub use client::CtapAuthenticator;
#[cfg(any(test, feature = "test-support"))]
#[cfg(target_os = "linux")]
pub use hardening::{harden_process, HardeningError};
#[cfg(any(test, feature = "test-support"))]
pub use hid::{HidTransport, TransportError};
#[cfg(any(test, feature = "test-support"))]
#[cfg(target_os = "linux")]
pub use hidraw::HidrawTransport;
#[cfg(any(test, feature = "test-support"))]
pub use memory::MemoryHid;
#[cfg(any(test, feature = "test-support"))]
pub use prompt::{Notice, PinBuffer, PinPrompt};
#[cfg(any(test, feature = "test-support"))]
pub use soft::{Drbg, SoftAuthenticator};
#[cfg(any(test, feature = "test-support"))]
#[cfg(target_os = "linux")]
pub use tty::TtyPrompt;

#![cfg(any(test, feature = "test-support"))]

pub mod cbc;
// Public module reachability keeps these crate-only helpers compatible with both
// `unreachable_pub` and Clippy's `redundant_pub_crate` lint.
#[doc(hidden)]
pub mod cbor;
pub mod client;
pub mod ctap;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod fdwait;
#[cfg(target_os = "linux")]
pub mod hardening;
pub mod hid;
#[cfg(target_os = "linux")]
pub mod hidraw;
pub mod info;
pub mod memory;
pub mod pin;
pub mod prompt;
pub mod soft;
#[cfg(target_os = "linux")]
pub mod tty;
#[cfg(test)]
#[doc(hidden)]
pub mod vectors;
pub mod webauthn;

pub use client::CtapAuthenticator;
#[cfg(target_os = "linux")]
pub use hardening::{harden_process, HardeningError};
pub use hid::{HidTransport, TransportError};
#[cfg(target_os = "linux")]
pub use hidraw::HidrawTransport;
pub use memory::MemoryHid;
pub use prompt::{Notice, PinBuffer, PinPrompt};
pub use soft::{Drbg, SoftAuthenticator};
#[cfg(target_os = "linux")]
pub use tty::TtyPrompt;

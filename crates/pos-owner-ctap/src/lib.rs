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

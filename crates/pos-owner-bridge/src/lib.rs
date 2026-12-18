pub mod authenticator;
pub mod bridge;
pub mod ceremony;
pub mod channel;
pub mod encryptor_lock;
pub mod enroll;
pub mod error;
#[cfg(feature = "test-support")]
pub mod fake;
pub mod host;
pub mod listener;
pub mod prf;
pub mod random;
pub mod status;
pub mod surface;
pub mod unlock;

// Shared with public Linux filesystem tests; public reachability keeps fixture
// helpers compatible with `unreachable_pub` without exposing deployable APIs.
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/mod.rs"]
pub mod encryptor_lock_test_support;

#[cfg(any(test, feature = "test-support"))]
pub use authenticator::OwnerAuthenticatorPort;
pub use bridge::{BridgeConfig, OwnerBridge, RestartProgress};
pub use enroll::{
    ConfirmedBinding, EnrollmentContext, EnrollmentPort, RootFingerprint, SealInputs,
};
pub use error::{
    BridgeError, ErrorClass, LifecycleCode, OwnerError, OwnerErrorKind, ProtocolCode,
    QuarantineCode, RejectedCode, UnavailableCode,
};
pub use host::{
    cleanup_record_bytes, folder_name, CeremonyHost, CeremonyReply, CleanupError, CleanupStore,
    LoopbackPort, ProbeResult, ProcessProbe, QuarantineKeeper, QuarantinePoll, ServedSnapshot,
};
pub use prf::PrfOutput;
pub use random::{MonotonicClock, OsRandom, SecureRandom, SystemClock};
pub use status::BridgeStatus;
pub use surface::{
    NavigationId, OwnerWebSurface, PostGuard, ProcessIdentity, ReplyImage, RequestImage,
    SurfaceError, SurfaceEvent, SurfaceSpec,
};
pub use unlock::{BindingUpdate, UnlockPort};

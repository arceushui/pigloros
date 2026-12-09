#![cfg(any(test, feature = "test-support"))]
//! The owner's enrollment and unlock ceremonies over the owner root's seams.
//!
//! The owner process calls these functions and never names the adapters, so
//! its sources stay free of the activation surface.

use pos_owner_bridge::{BridgeError, CeremonyHost, MonotonicClock, OwnerBridge, SecureRandom};
use pos_owner_bridge_codec::SubjectId;

use crate::enrollment::OwnerEnrollmentAdapter;
use crate::root::OwnerRootSeamsV1;
use crate::stores::QualifiedOwnerStores;
use crate::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry};

/// The epoch the next enrollment of `subject` would take.
///
/// # Errors
/// Returns the refusal of opening an enrollment.
pub fn next_enrollment_epoch<R: SecureRandom>(
    seams: &mut OwnerRootSeamsV1<'_>,
    subject: SubjectId,
    random: R,
) -> Result<u64, BridgeError> {
    OwnerEnrollmentAdapter::open(
        seams.lock,
        subject,
        None,
        QualifiedOwnerStores::new(&mut *seams.store),
        random,
    )
    .map(|adapter| adapter.context().epoch)
}

/// Enroll `subject` through the ceremony of the bridge that `bridge` builds.
///
/// The enrollment is opened first, and the bridge is built only when it opened.
///
/// # Errors
/// Returns the refusal of opening the enrollment, of building the bridge or of
/// the ceremony.
pub fn enroll_subject<H, R, C, S, E>(
    seams: &mut OwnerRootSeamsV1<'_>,
    subject: SubjectId,
    random: S,
    bridge: impl FnOnce() -> Result<OwnerBridge<H, R, C>, E>,
) -> Result<(), E>
where
    H: CeremonyHost,
    R: SecureRandom,
    C: MonotonicClock,
    S: SecureRandom,
    E: From<BridgeError>,
{
    let mut adapter = OwnerEnrollmentAdapter::open(
        seams.lock,
        subject,
        None,
        QualifiedOwnerStores::new(&mut *seams.store),
        random,
    )?;
    let context = adapter.context().clone();
    let mut owner_bridge = bridge()?;
    owner_bridge.enroll(&context, &mut adapter).map_err(E::from)
}

/// Unlock the key of `subject` at `epoch` through the ceremony of the bridge
/// that `bridge` builds.
///
/// The unlock is opened first, and the bridge is built only when it opened.
///
/// # Errors
/// Returns the refusal of opening the unlock, of building the bridge or of the
/// ceremony.
pub fn unlock_subject<H, R, C, E>(
    seams: &mut OwnerRootSeamsV1<'_>,
    subject: SubjectId,
    epoch: u64,
    bridge: impl FnOnce() -> Result<OwnerBridge<H, R, C>, E>,
) -> Result<SubjectKeyringEntry, E>
where
    H: CeremonyHost,
    R: SecureRandom,
    C: MonotonicClock,
    E: From<BridgeError>,
{
    let mut stores = QualifiedOwnerStores::new(&mut *seams.store);
    let mut adapter = OwnerUnlockAdapter::open(seams.lock, subject, epoch, &mut stores)?;
    let request = adapter.request();
    let mut owner_bridge = bridge()?;
    request
        .binding()
        .and_then(|binding| owner_bridge.unlock(&binding, request.prf_input(), &mut adapter))
        .map_err(E::from)
}

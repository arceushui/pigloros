#![cfg(any(test, feature = "test-support"))]

use pos_owner_bridge::{BridgeError, CeremonyHost, MonotonicClock, OwnerBridge, SecureRandom};
use pos_owner_bridge_codec::SubjectId;

use crate::enrollment::OwnerEnrollmentAdapter;
use crate::root::OwnerRootSeamsV1;
use crate::stores::{Enrollment, QualifiedOwnerStores};
use crate::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry};

/// # Errors
/// Returns any failure from opening enrollment, building the bridge, or running the ceremony.
pub fn enroll_subject<H, R, C, S, E>(
    seams: &mut OwnerRootSeamsV1<'_>,
    subject: SubjectId,
    enrollment: Enrollment,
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
        QualifiedOwnerStores::for_enrollment(&mut *seams.store, enrollment),
        random,
    )?;
    let context = adapter.context().clone();
    let mut owner_bridge = bridge()?;
    owner_bridge.enroll(&context, &mut adapter).map_err(E::from)
}

/// # Errors
/// Returns any failure from opening unlock, building the bridge, or running the ceremony.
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

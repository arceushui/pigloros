#![cfg(any(test, feature = "test-support"))]
//! Enrollment and unlock ceremonies run over the seams of a composed owner root.
//!
//! The ceremony functions open the adapter, build the ceremony bridge with a
//! caller-supplied builder only after the adapter opened, and run the
//! ceremony.

use pos_owner_bridge::{BridgeError, CeremonyHost, MonotonicClock, OwnerBridge, SecureRandom};
use pos_owner_bridge_codec::SubjectId;

use crate::enrollment::OwnerEnrollmentAdapter;
use crate::root::OwnerRootSeamsV1;
use crate::stores::QualifiedOwnerStores;
use crate::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry};

/// Which enrollment a ceremony registers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enrollment {
    /// The subject's first key: the registration refuses while the owner holds
    /// an active, retained or pending key.
    First,
    /// A further key of an enrolled subject.
    Additional,
}

/// Enroll `subject` through a ceremony bridge from `bridge`.
///
/// The enrollment is opened first, and `bridge` runs only when it opened. A
/// [`Enrollment::First`] registration refuses inside its own transaction when
/// the owner already holds a live key.
///
/// # Errors
/// Returns the refusal of opening the enrollment, of building the bridge or of
/// the ceremony.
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
        match enrollment {
            Enrollment::First => QualifiedOwnerStores::first_enrollment(&mut *seams.store),
            Enrollment::Additional => QualifiedOwnerStores::new(&mut *seams.store),
        },
        random,
    )?;
    let context = adapter.context().clone();
    let mut owner_bridge = bridge()?;
    owner_bridge.enroll(&context, &mut adapter).map_err(E::from)
}

/// Unlock the key of `subject` at `epoch` through a ceremony bridge from
/// `bridge`.
///
/// The unlock is opened first, and `bridge` runs only when it opened.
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

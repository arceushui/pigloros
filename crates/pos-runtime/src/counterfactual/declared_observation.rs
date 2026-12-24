//! The digest of what a stager's Drivers are declared to observe.
//!
//! A generation receipt binds it at admission, so a later suffix call cannot
//! continue the generation under another delivered set.

use pos_core::{Hash, Kind};

use crate::community_plugin_host::cbor;
use crate::driver::InterventionTargetV1;

/// Domain tag of the declared-observation digest.
const DOMAIN: &[u8] = b"PiglorOS.DeclaredObservation.v1\0";

/// What one Driver declared it observes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredDriverObservationV1 {
    /// Whether the Driver reads the full verified Event prefix.
    pub verified_prefix_required: bool,
    /// The Event types the Driver subscribes to, in its declaration order,
    /// duplicates kept.
    pub event_subscriptions: Vec<Kind>,
}

/// Everything a stager's Drivers are declared to observe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredObservationV1 {
    /// The Intervention targets the stager delivers, in its declaration order.
    pub intervention_targets: Vec<InterventionTargetV1>,
    /// Each Driver's observation, one entry per Driver in registration order.
    pub driver_observations: Vec<DeclaredDriverObservationV1>,
}

/// `BLAKE3(domain || CBOR([targets, drivers]))`, order significant.
///
/// Each target is `[target_schema_id, target_field]` and each Driver is
/// `[verified_prefix_required, [event type, ...]]`.
#[must_use]
pub fn declared_observation_digest_v1(
    targets: &[InterventionTargetV1],
    drivers: &[DeclaredDriverObservationV1],
) -> Hash {
    let mut out = DOMAIN.to_vec();
    cbor::array(&mut out, 2);
    cbor::array(&mut out, targets.len());
    for target in targets {
        encode_target(&mut out, target);
    }
    cbor::array(&mut out, drivers.len());
    for driver in drivers {
        encode_driver(&mut out, driver);
    }
    Hash::from_bytes(*blake3::hash(&out).as_bytes())
}

fn encode_target(out: &mut Vec<u8>, target: &InterventionTargetV1) {
    cbor::array(out, 2);
    cbor::unsigned(out, u64::from(target.target_schema_id));
    cbor::text(out, &target.target_field);
}

fn encode_driver(out: &mut Vec<u8>, driver: &DeclaredDriverObservationV1) {
    cbor::array(out, 2);
    cbor::boolean(out, driver.verified_prefix_required);
    cbor::array(out, driver.event_subscriptions.len());
    for kind in &driver.event_subscriptions {
        cbor::text(out, kind.as_str());
    }
}

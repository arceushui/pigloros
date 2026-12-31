//! The quantities an Ensemble can measure, and their conversion to the stored
//! integer unit.

use pos_plugin_world::WorldObservationV1;

/// The one state schema whose fields can be measured.
pub const MEASURE_STATE_SCHEMA_ID: &str = "world.body.v1";
/// The conversion that every measured value is stored with.
pub const MEASURE_CONVERSION: &str = "measure-micro-v1";

/// The largest magnitude of a converted value.
const MAX_MICRO: u128 = 562_949_953_421_311;
const MICRO: u64 = 1_000_000;

/// Why a value has no conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MeasureErrorV1 {
    /// The value is a `NaN` or infinite.
    #[error("the value is not finite")]
    NonFinite,
    /// The converted value is beyond the bound.
    #[error("the value is out of range")]
    OutOfRange,
}

/// `value` in millionths, rounded half to even.
///
/// The arithmetic is exact: the product of an `f32` significand and one million
/// fits an integer.
///
/// # Errors
/// [`MeasureErrorV1`].
pub fn measure_micro_v1(value: f32) -> Result<i64, MeasureErrorV1> {
    if !value.is_finite() {
        return Err(MeasureErrorV1::NonFinite);
    }
    let bits = value.to_bits();
    let exponent = (bits >> 23) & 0xff;
    let mantissa = bits & 0x007f_ffff;
    let significand = mantissa | u32::from(exponent != 0) << 23;
    // The value is `significand * 2^(exponent - 150)`.
    let biased = exponent.max(1);
    let product = u128::from(u64::from(significand) * MICRO);
    let magnitude = if biased >= 150 {
        // A shift of 64 already takes every nonzero product past the bound.
        product << (biased - 150).min(64)
    } else {
        shifted_half_even(product, (150 - biased).min(127))
    };
    let magnitude = i64::try_from(magnitude.min(MAX_MICRO + 1))
        .ok()
        .filter(|_| magnitude <= MAX_MICRO)
        .ok_or(MeasureErrorV1::OutOfRange)?;
    Ok(if value.is_sign_negative() {
        -magnitude
    } else {
        magnitude
    })
}

/// `product / 2^shift`, rounded half to even, for a `shift` of 1 to 127.
fn shifted_half_even(product: u128, shift: u32) -> u128 {
    let quotient = product >> shift;
    let remainder = product & ((1 << shift) - 1);
    let half = 1 << (shift - 1);
    let up = remainder > half || (remainder == half && quotient & 1 == 1);
    quotient + u128::from(up)
}

/// Whether `field` of `state_schema_id` can be measured.
#[must_use]
pub fn is_measurable(state_schema_id: &str, field: &str) -> bool {
    state_schema_id == MEASURE_STATE_SCHEMA_ID && measure_unit(field).is_some()
}

/// The unit of a converted value of `field`, if it can be measured.
#[must_use]
pub fn measure_unit(field: &str) -> Option<&'static str> {
    match field {
        "pos_x" | "pos_y" | "pos_z" => Some("micrometre"),
        "vel_lin_x" | "vel_lin_y" | "vel_lin_z" => Some("micrometre-per-second"),
        _ => None,
    }
}

/// The value of `field` in `observation`, if it can be measured.
#[must_use]
pub fn observed_value(observation: &WorldObservationV1, field: &str) -> Option<f32> {
    match field {
        "pos_x" => Some(observation.pos_x),
        "pos_y" => Some(observation.pos_y),
        "pos_z" => Some(observation.pos_z),
        "vel_lin_x" => Some(observation.vel_lin_x),
        "vel_lin_y" => Some(observation.vel_lin_y),
        "vel_lin_z" => Some(observation.vel_lin_z),
        _ => None,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

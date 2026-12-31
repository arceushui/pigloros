use super::*;

#[test]
fn documented_vectors_convert() {
    let two_to_the_minus_seven = f32::from_bits(0x3c00_0000);
    let cases: [(f32, i64); 10] = [
        (0.1, 100_000),
        (two_to_the_minus_seven, 7_812),
        (3.0 * two_to_the_minus_seven, 23_438),
        (-two_to_the_minus_seven, -7_812),
        (-0.0, 0),
        (-f32::from_bits(0x3500_0000), 0),
        (f32::from_bits(0x449a_522b), 1_234_567_749),
        (f32::from_bits(0x4e06_37bd), 562_949_952_000_000),
        (-f32::from_bits(0x4e06_37bd), -562_949_952_000_000),
        (f32::from_bits(1), 0),
    ];
    for (value, micro) in cases {
        assert_eq!(measure_micro_v1(value), Ok(micro), "{value}");
    }
}

#[test]
fn values_past_the_bound_or_not_finite_have_no_conversion() {
    let out_of_range = Err(MeasureErrorV1::OutOfRange);
    let past = f32::from_bits(0x4e06_37be);
    for value in [past, -past, f32::MAX, f32::MIN] {
        assert_eq!(measure_micro_v1(value), out_of_range, "{value}");
    }
    for value in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        assert_eq!(measure_micro_v1(value), Err(MeasureErrorV1::NonFinite));
    }
}

/// The same conversion in `f64`, in which the product of an `f32` and one
/// million is exact.
fn float_form(value: f32) -> Option<String> {
    let rounded = (f64::from(value) * 1_000_000.0).round_ties_even();
    (rounded.abs() <= 562_949_953_421_311.0).then(|| {
        let text = format!("{rounded:.0}");
        if text == "-0" {
            "0".to_owned()
        } else {
            text
        }
    })
}

#[test]
fn the_integer_and_float_forms_agree() {
    let mantissas: [u32; 6] = [0, 1, 2, (1 << 22) - 1, 1 << 22, (1 << 23) - 1];
    let structured = (0..2_u32)
        .flat_map(|sign| (0..255_u32).map(move |exponent| sign << 31 | exponent << 23))
        .flat_map(|high| mantissas.map(|mantissa| f32::from_bits(high | mantissa)));
    // Every odd multiple of 2^-7 is halfway between two millionths.
    let two_to_the_minus_seven = f32::from_bits(0x3c00_0000);
    let ties =
        (0..4_096_u16).map(move |step| f32::from(2 * step + 1) * two_to_the_minus_seven);
    let bound = 0x4e06_37bd_u32;
    let neighbours = (bound - 4..=bound + 4).map(f32::from_bits);
    for value in structured.chain(ties).chain(neighbours) {
        let integer = measure_micro_v1(value).ok().map(|micro| micro.to_string());
        assert_eq!(integer, float_form(value), "{value:e}");
    }
}

#[test]
fn only_the_listed_fields_of_the_body_schema_are_measured() {
    for field in ["pos_x", "pos_y", "pos_z"] {
        assert_eq!(measure_unit(field), Some("micrometre"));
        assert!(is_measurable("world.body.v1", field));
        assert!(!is_measurable("world.body.v2", field));
    }
    for field in ["vel_lin_x", "vel_lin_y", "vel_lin_z"] {
        assert_eq!(measure_unit(field), Some("micrometre-per-second"));
        assert!(is_measurable("world.body.v1", field));
    }
    assert_eq!(measure_unit("orient_w"), None);
    assert!(!is_measurable("world.body.v1", "orient_w"));
}

#[test]
fn each_measured_field_reads_its_own_value() {
    let observation = WorldObservationV1 {
        body_entity_id: pos_core::EntityId::new(),
        tick: 1,
        step_index: 0,
        pos_x: 1.0,
        pos_y: 2.0,
        pos_z: 3.0,
        orient_w: 1.0,
        orient_x: 0.0,
        orient_y: 0.0,
        orient_z: 0.0,
        vel_lin_x: 4.0,
        vel_lin_y: 5.0,
        vel_lin_z: 6.0,
        vel_ang_x: 0.0,
        vel_ang_y: 0.0,
        vel_ang_z: 0.0,
        sensor_kind: 0,
        sensor_value: Vec::new(),
    };
    let fields = [
        "pos_x",
        "pos_y",
        "pos_z",
        "vel_lin_x",
        "vel_lin_y",
        "vel_lin_z",
    ];
    let values = fields.map(|field| observed_value(&observation, field));
    assert_eq!(values, [1.0_f32, 2.0, 3.0, 4.0, 5.0, 6.0].map(Some));
    assert_eq!(observed_value(&observation, "tick"), None);
}

//! Exact preimage and digest vectors of the declared-observation digest.

use pos_core::{Hash, Kind};
use pos_runtime::counterfactual::declared_observation::{
    declared_observation_digest_v1, DeclaredDriverObservationV1,
};
use pos_runtime::driver::InterventionTargetV1;

const DOMAIN: &[u8] = b"PiglorOS.DeclaredObservation.v1\0";
const SIGNAL: &str = "society.signal";

fn target(target_schema_id: u32, field: &str) -> InterventionTargetV1 {
    InterventionTargetV1 {
        target_schema_id,
        target_field: field.to_owned(),
    }
}

fn driver(verified_prefix_required: bool, kinds: &[&str]) -> DeclaredDriverObservationV1 {
    DeclaredDriverObservationV1 {
        verified_prefix_required,
        event_subscriptions: kinds.iter().copied().map(Kind::new).collect(),
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .filter_map(|pair| std::str::from_utf8(pair).ok())
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .collect()
}

/// The digest of the targets and Drivers is `pinned`, and `pinned` is the
/// BLAKE3 of the domain followed by the CBOR bytes `cbor`.
fn assert_vector(
    targets: &[InterventionTargetV1],
    drivers: &[DeclaredDriverObservationV1],
    cbor: &[u8],
    pinned: &str,
) {
    let preimage = [DOMAIN, cbor].concat();
    let expected = Hash::from_bytes(*blake3::hash(&preimage).as_bytes());
    assert_eq!(
        declared_observation_digest_v1(targets, drivers),
        expected,
        "{pinned}"
    );
    assert_eq!(expected.as_bytes().to_vec(), bytes(pinned), "{pinned}");
}

#[test]
fn target_only_vectors_are_exact() {
    assert_vector(
        &[],
        &[],
        &bytes("828080"),
        "98b595791d6b5bf73a28e00137fc6d397070782be25565ee8fe47a3696a02603",
    );
    assert_vector(
        &[target(0x4749_5631, "value_micro")],
        &[],
        &bytes("8281821a474956316b76616c75655f6d6963726f80"),
        "9e14916653e28ab435f96c4e3a0cc2701c210a00174001eecae3c045bdce3050",
    );
    assert_vector(
        &[target(1, "a"), target(2, "b")],
        &[],
        &bytes("8282820161618202616280"),
        "ddc710e7b964843103c37c0b8df5a0deb83814645ca912f32306e16d8124adc0",
    );
    assert_vector(
        &[target(2, "b"), target(1, "a")],
        &[],
        &bytes("8282820261628201616180"),
        "074e35400db03befb3f25827bd0218a9a82c536b7ed8ea61e109e8bc08d6f1cc",
    );
}

#[test]
fn every_integer_head_width_and_a_long_field_are_encoded_shortest() {
    let widths = [
        target(0, ""),
        target(23, "x"),
        target(24, "x"),
        target(255, "x"),
        target(256, "x"),
        target(65_535, "x"),
        target(65_536, "x"),
        target(u32::MAX, "x"),
    ];
    assert_vector(
        &widths,
        &[],
        &bytes(concat!(
            "82888200608217617882181861788218ff6178821901006178",
            "8219ffff6178821a000100006178821affffffff617880"
        )),
        "580995085eee5bb47892602609252aa82fb0e40ce71c6cbb3ee7b05cc480cffc",
    );
    let long = "f".repeat(128);
    let cbor = [&bytes("828182077880")[..], long.as_bytes(), &[0x80]].concat();
    assert_eq!(cbor.len(), 135);
    assert_vector(
        &[target(7, &long)],
        &[],
        &cbor,
        "25848bc606dc75276470dc6d836b0fa177d8b011b6200a8e9345ec47b10e599b",
    );
}

#[test]
fn driver_vectors_are_exact() {
    let signal = driver(false, &[SIGNAL]);
    let encoded = "82f4816e736f63696574792e7369676e616c";
    assert_vector(
        &[],
        &[driver(false, &[])],
        &bytes("82808182f480"),
        "128eeb184c010d56c116d86697dadae20bba654018484dd16e3360c6fe92ab84",
    );
    assert_vector(
        &[],
        std::slice::from_ref(&signal),
        &bytes(&format!("828081{encoded}")),
        "8c3a8aa0a7bdf19919488eecb45b5d9501d26d240d0d909b8335cf9ca73aa54d",
    );
    assert_vector(
        &[],
        &[signal.clone(), signal.clone(), signal.clone()],
        &bytes(&format!("828083{encoded}{encoded}{encoded}")),
        "edb0ac49824115341a5a60e7c84d2bde337f56c05c512b4487b8433ec0478655",
    );
    assert_vector(
        &[target(0x4749_5631, "value_micro")],
        &[signal],
        &bytes(&format!(
            "8281821a474956316b76616c75655f6d6963726f81{encoded}"
        )),
        "f118ea231f9683fa04c66c3d3e25531aa6117a78019d4dab8f83ec377025c58f",
    );
}

#[test]
fn driver_order_list_split_and_prefix_flag_change_the_digest() {
    assert_vector(
        &[],
        &[driver(false, &["a"]), driver(false, &["b"])],
        &bytes("82808282f481616182f4816162"),
        "3979aaf4d96488dbd386c723c5382de3fe44603059b4d46345c7ad12b909935e",
    );
    assert_vector(
        &[],
        &[driver(false, &["b"]), driver(false, &["a"])],
        &bytes("82808282f481616282f4816161"),
        "8f74189da388226384425e568c4028af0adbda7fdc73add772745a14da32e358",
    );
    assert_vector(
        &[],
        &[driver(false, &["a", "b"])],
        &bytes("82808182f48261616162"),
        "faffd8cc8e749857b46f3d06d18b8ca453551b18b4f0322482211babcee6bc64",
    );
    assert_vector(
        &[],
        &[driver(true, &[SIGNAL])],
        &bytes("82808182f5816e736f63696574792e7369676e616c"),
        "96682d646d299b6037531ba7494246804ec05acbe248f4223abad7eed912d3d1",
    );
}

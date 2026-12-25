use pos_core::{
    ExecutableBudgetErrorV1, ExecutableBudgetPolicyInputV1, ExecutableBudgetPolicyV1,
    FidelityBudgetV1, Hash, PluginCpuReservationV1, WorkloadProfileV1, WorldCutMeterIdentityV1,
};

fn policy_input() -> ExecutableBudgetPolicyInputV1 {
    ExecutableBudgetPolicyInputV1 {
        revision: 1,
        workload_profile: WorkloadProfileV1::Interactive,
        cut_budget_family: 0,
        max_event_bytes: 4096,
        fidelity_budgets: [
            FidelityBudgetV1 {
                level: 0,
                max_events: 100,
                max_bytes: 100_000,
                max_cpu_us: 500_000,
                shared_host_cpu_reservation_us: 100,
            },
            FidelityBudgetV1 {
                level: 1,
                max_events: 100,
                max_bytes: 100_000,
                max_cpu_us: 250_000,
                shared_host_cpu_reservation_us: 100,
            },
            FidelityBudgetV1 {
                level: 2,
                max_events: 100,
                max_bytes: 100_000,
                max_cpu_us: 50_000,
                shared_host_cpu_reservation_us: 100,
            },
        ],
        plugin_cpu_reservations: vec![PluginCpuReservationV1 {
            plugin_id: pos_core::PluginId::from_ulid(ulid::Ulid::from(1)),
            cpu_reservations_us: [100, 100, 100],
        }],
        accounting_semantics: 0,
        worldcut_meter: WorldCutMeterIdentityV1::MeterProfile(Hash::from_bytes([7; 32])),
        max_pass_wall_duration_us: 1_000,
    }
}

fn policy() -> Result<ExecutableBudgetPolicyV1, ExecutableBudgetErrorV1> {
    ExecutableBudgetPolicyV1::new(policy_input())
}

#[test]
fn public_policy_round_trips_and_has_stable_identity() -> Result<(), Box<dyn std::error::Error>> {
    let policy = policy()?;
    let bytes = policy.to_canonical_cbor();
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&bytes)?,
        policy
    );
    let mut changed = policy.fields().clone();
    changed.worldcut_meter = WorldCutMeterIdentityV1::MeterProfile(Hash::from_bytes([8; 32]));
    assert_ne!(
        policy.digest(),
        ExecutableBudgetPolicyV1::new(changed)?.digest()
    );
    Ok(())
}

#[test]
fn public_policy_rejects_noncanonical_plugin_order() {
    let mut input = policy_input();
    input.plugin_cpu_reservations = vec![
        PluginCpuReservationV1 {
            plugin_id: pos_core::PluginId::from_ulid(ulid::Ulid::from(2)),
            cpu_reservations_us: [1, 1, 1],
        },
        PluginCpuReservationV1 {
            plugin_id: pos_core::PluginId::from_ulid(ulid::Ulid::from(1)),
            cpu_reservations_us: [1, 1, 1],
        },
    ];
    assert_eq!(
        ExecutableBudgetPolicyV1::new(input),
        Err(ExecutableBudgetErrorV1::NonCanonical)
    );
}

#[test]
fn public_policy_rejects_fidelity_values_above_adr049_caps() {
    let mut input = policy_input();
    input.fidelity_budgets[0].max_events = 65_537;
    assert_eq!(
        ExecutableBudgetPolicyV1::new(input),
        Err(ExecutableBudgetErrorV1::FieldOutOfBounds)
    );
}

#[test]
fn public_policy_rejects_noncanonical_integer_width() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = policy()?.to_canonical_cbor();
    bytes[7] = 0x18;
    bytes.insert(8, 1);
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&bytes),
        Err(ExecutableBudgetErrorV1::NonCanonical)
    );
    Ok(())
}

#[test]
fn public_decoder_closes_truncation_and_envelope_boundaries(
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = policy()?.to_canonical_cbor();
    for end in 0..bytes.len() {
        assert!(
            ExecutableBudgetPolicyV1::from_canonical_cbor(&bytes[..end]).is_err(),
            "truncated EBP1 prefix unexpectedly decoded at {end}"
        );
    }

    let mut oversized = bytes.clone();
    oversized.resize(65_537, 0);
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&oversized),
        Err(ExecutableBudgetErrorV1::FieldOutOfBounds)
    );

    let mut unsupported = bytes.clone();
    unsupported[2] = b'X';
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&unsupported),
        Err(ExecutableBudgetErrorV1::UnsupportedValue)
    );

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&trailing),
        Err(ExecutableBudgetErrorV1::NonCanonical)
    );

    let mut unsupported_profile = bytes.clone();
    unsupported_profile[8] = 3;
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&unsupported_profile),
        Err(ExecutableBudgetErrorV1::UnsupportedValue)
    );

    let mut invalid_revision = bytes;
    invalid_revision[7] = 0;
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&invalid_revision),
        Err(ExecutableBudgetErrorV1::FieldOutOfBounds)
    );
    Ok(())
}

/// The canonical bytes of `policy_input()` with `meter` as the encoded position 9.
#[rustfmt::skip]
fn golden_policy_bytes(meter: &[u8]) -> Vec<u8> {
    [
        &[
            0x8b, 0x44, b'E', b'B', b'P', b'1', 0x01,
            0x01, 0x00, 0x00, 0x19, 0x10, 0x00,
            0x83,
            0x85, 0x00, 0x18, 0x64, 0x1a, 0x00, 0x01, 0x86, 0xa0,
            0x1a, 0x00, 0x07, 0xa1, 0x20, 0x18, 0x64,
            0x85, 0x01, 0x18, 0x64, 0x1a, 0x00, 0x01, 0x86, 0xa0,
            0x1a, 0x00, 0x03, 0xd0, 0x90, 0x18, 0x64,
            0x85, 0x02, 0x18, 0x64, 0x1a, 0x00, 0x01, 0x86, 0xa0,
            0x19, 0xc3, 0x50, 0x18, 0x64,
            0x81, 0x82, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            0x83, 0x18, 0x64, 0x18, 0x64, 0x18, 0x64,
            0x00,
        ][..],
        meter,
        &[0x19, 0x03, 0xe8],
    ]
    .concat()
}

/// `[kind, bstr32]` with every digest byte equal to `fill`.
fn meter_with_digest(kind: u8, fill: u8) -> Vec<u8> {
    [&[0x82, kind, 0x58, 0x20][..], &[fill; 32]].concat()
}

#[test]
fn worldcut_meter_identity_has_golden_bytes_and_round_trips(
) -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (WorldCutMeterIdentityV1::NotInstalled, vec![0x81, 0x00]),
        (
            WorldCutMeterIdentityV1::MeterProfile(Hash::from_bytes([7; 32])),
            meter_with_digest(1, 7),
        ),
    ];
    for (worldcut_meter, encoded) in cases {
        let mut input = policy_input();
        input.worldcut_meter = worldcut_meter;
        let policy = ExecutableBudgetPolicyV1::new(input)?;
        let bytes = golden_policy_bytes(&encoded);
        assert_eq!(policy.to_canonical_cbor(), bytes);
        assert_eq!(
            ExecutableBudgetPolicyV1::from_canonical_cbor(&bytes)?,
            policy
        );
    }
    Ok(())
}

#[test]
fn worldcut_meter_identity_decoder_refuses_every_other_shape() {
    use ExecutableBudgetErrorV1::{
        FieldOutOfBounds, InvalidEncoding, NonCanonical, UnsupportedValue,
    };
    let bare_hash = [&[0x58, 0x20][..], &[7; 32]].concat();
    let cases = [
        (bare_hash, InvalidEncoding),
        (vec![0x00], InvalidEncoding),
        (vec![0x80], InvalidEncoding),
        (meter_with_digest(0, 7), InvalidEncoding),
        (vec![0x81, 0x01], InvalidEncoding),
        (vec![0x82, 0x01, 0x41, 0x07], InvalidEncoding),
        (vec![0x81, 0x02], UnsupportedValue),
        (meter_with_digest(2, 7), UnsupportedValue),
        (meter_with_digest(1, 0), FieldOutOfBounds),
        (vec![0x81, 0x18, 0x00], NonCanonical),
    ];
    for (encoded, expected) in cases {
        assert_eq!(
            ExecutableBudgetPolicyV1::from_canonical_cbor(&golden_policy_bytes(&encoded)),
            Err(expected),
            "meter bytes {encoded:02x?}"
        );
    }
    let mut trailing = golden_policy_bytes(&[0x81, 0x00]);
    trailing.push(0);
    assert_eq!(
        ExecutableBudgetPolicyV1::from_canonical_cbor(&trailing),
        Err(NonCanonical)
    );
    let mut zero = policy_input();
    zero.worldcut_meter = WorldCutMeterIdentityV1::MeterProfile(Hash::zero());
    assert_eq!(ExecutableBudgetPolicyV1::new(zero), Err(FieldOutOfBounds));
}

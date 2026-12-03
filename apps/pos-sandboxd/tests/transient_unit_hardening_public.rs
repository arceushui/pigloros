use std::error::Error;
use std::fmt::Debug;

use pos_sandboxd::{
    SystemdHardeningReadback, SystemdHardeningReadbackValue, SystemdHardeningValue,
    TransientUnitHardening, TransientUnitHardeningError,
};
use serde::{de::DeserializeOwned, Serialize};
use zbus::{
    wire::{serialized::Context, to_bytes, LE},
    zvariant::Type,
    Variant,
};

#[test]
fn static_hardening_bundle_has_exact_names_values_signatures_and_dbus_roundtrips(
) -> Result<(), Box<dyn Error>> {
    let properties = TransientUnitHardening::requested_properties();
    let expected = expected_static_hardening_properties();
    assert_eq!(properties.len(), expected.len());

    for (property, (name, signature, value)) in properties.iter().zip(expected) {
        assert_eq!(property.name(), name);
        assert_eq!(property.value(), value);
        assert_eq!(property.value().dbus_signature(), signature);
        assert_dbus_roundtrip(property.value())?;
    }
    Ok(())
}

const fn expected_static_hardening_properties(
) -> [(&'static str, &'static str, SystemdHardeningValue); 34] {
    [
        ("Type", "s", SystemdHardeningValue::String("exec")),
        ("DynamicUser", "b", SystemdHardeningValue::Bool(true)),
        ("NoNewPrivileges", "b", SystemdHardeningValue::Bool(true)),
        ("PrivateDevices", "b", SystemdHardeningValue::Bool(true)),
        ("PrivateIPC", "b", SystemdHardeningValue::Bool(true)),
        ("PrivateMounts", "b", SystemdHardeningValue::Bool(true)),
        ("PrivateNetwork", "b", SystemdHardeningValue::Bool(true)),
        ("PrivatePIDs", "s", SystemdHardeningValue::String("yes")),
        ("PrivateUsersEx", "s", SystemdHardeningValue::String("self")),
        ("CapabilityBoundingSet", "t", SystemdHardeningValue::U64(0)),
        ("AmbientCapabilities", "t", SystemdHardeningValue::U64(0)),
        (
            "ProtectSystem",
            "s",
            SystemdHardeningValue::String("strict"),
        ),
        ("ProtectHome", "s", SystemdHardeningValue::String("yes")),
        (
            "ProtectControlGroupsEx",
            "s",
            SystemdHardeningValue::String("strict"),
        ),
        (
            "ProtectKernelTunables",
            "b",
            SystemdHardeningValue::Bool(true),
        ),
        (
            "ProtectKernelModules",
            "b",
            SystemdHardeningValue::Bool(true),
        ),
        ("ProtectKernelLogs", "b", SystemdHardeningValue::Bool(true)),
        ("ProtectClock", "b", SystemdHardeningValue::Bool(true)),
        ("ProtectHostname", "b", SystemdHardeningValue::Bool(true)),
        (
            "ProtectProc",
            "s",
            SystemdHardeningValue::String("invisible"),
        ),
        ("ProcSubset", "s", SystemdHardeningValue::String("pid")),
        (
            "RestrictNamespaces",
            "t",
            SystemdHardeningValue::U64(0x7e02_0080),
        ),
        ("RestrictSUIDSGID", "b", SystemdHardeningValue::Bool(true)),
        ("RestrictRealtime", "b", SystemdHardeningValue::Bool(true)),
        ("LockPersonality", "b", SystemdHardeningValue::Bool(true)),
        (
            "SystemCallArchitectures",
            "as",
            SystemdHardeningValue::StringArray(&["native"]),
        ),
        ("SystemCallErrorNumber", "i", SystemdHardeningValue::I32(1)),
        ("UMask", "u", SystemdHardeningValue::U32(0o077)),
        (
            "KillMode",
            "s",
            SystemdHardeningValue::String("control-group"),
        ),
        ("KillSignal", "i", SystemdHardeningValue::I32(9)),
        ("SendSIGKILL", "b", SystemdHardeningValue::Bool(true)),
        // ADR-069 R10 §4.2: no enum routes a standard stream anywhere.
        ("StandardInput", "s", SystemdHardeningValue::String("null")),
        ("StandardOutput", "s", SystemdHardeningValue::String("null")),
        ("StandardError", "s", SystemdHardeningValue::String("null")),
    ]
}

fn assert_dbus_roundtrip(value: SystemdHardeningValue) -> Result<(), Box<dyn Error>> {
    match value {
        SystemdHardeningValue::Bool(value) => roundtrip(&value, "b"),
        SystemdHardeningValue::String(value) => roundtrip(&value.to_owned(), "s"),
        SystemdHardeningValue::U64(value) => roundtrip(&value, "t"),
        SystemdHardeningValue::U32(value) => roundtrip(&value, "u"),
        SystemdHardeningValue::I32(value) => roundtrip(&value, "i"),
        SystemdHardeningValue::StringArray(value) => roundtrip(
            &value.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "as",
        ),
    }
}

fn roundtrip<T>(value: &T, signature: &str) -> Result<(), Box<dyn Error>>
where
    T: Clone + Debug + PartialEq + Serialize + DeserializeOwned + Type,
    Variant<'static>: From<T>,
{
    assert_eq!(
        Variant::from(value.clone()).value_signature().to_string(),
        signature
    );
    let encoded = to_bytes(Context::new(LE, 0), value)?;
    let (decoded, consumed): (T, usize) = encoded.deserialize()?;
    assert_eq!(&decoded, value);
    assert_eq!(consumed, encoded.len());
    Ok(())
}

#[test]
fn only_the_complete_ordered_static_bundle_is_accepted() {
    let expected = TransientUnitHardening::requested_properties();
    let readback = exact_readback(expected);
    assert_eq!(TransientUnitHardening::verify_readback(&readback), Ok(()));

    let mut missing = readback.clone();
    missing.pop();
    let mut extra = readback.clone();
    extra.push(readback[0].clone());
    let mut reordered = readback.clone();
    reordered.swap(0, 1);
    let mut renamed = readback;
    renamed[0] = SystemdHardeningReadback::new(
        "NotType",
        SystemdHardeningReadbackValue::String("exec".to_owned()),
    );

    for readback in [missing, extra, reordered, renamed] {
        assert_eq!(
            TransientUnitHardening::verify_readback(&readback),
            Err(TransientUnitHardeningError::ReadbackMismatch)
        );
    }
}

#[test]
fn every_static_readback_value_and_signature_must_match() {
    let expected = TransientUnitHardening::requested_properties();

    for (index, property) in expected.iter().enumerate() {
        let mut readback = exact_readback(expected);
        readback[index] = SystemdHardeningReadback::new(
            property.name(),
            substituted_readback_value(property.value()),
        );
        assert_eq!(
            TransientUnitHardening::verify_readback(&readback),
            Err(TransientUnitHardeningError::ReadbackMismatch)
        );
    }
}

fn exact_readback(
    properties: &[pos_sandboxd::SystemdHardeningProperty],
) -> Vec<SystemdHardeningReadback> {
    properties
        .iter()
        .map(|property| SystemdHardeningReadback::new(property.name(), property.value().into()))
        .collect()
}

fn substituted_readback_value(value: SystemdHardeningValue) -> SystemdHardeningReadbackValue {
    match value {
        SystemdHardeningValue::Bool(_) => SystemdHardeningReadbackValue::Bool(false),
        SystemdHardeningValue::String(_) => SystemdHardeningReadbackValue::U64(0),
        SystemdHardeningValue::U64(_) => SystemdHardeningReadbackValue::U32(0),
        SystemdHardeningValue::U32(_) => SystemdHardeningReadbackValue::String("0".to_owned()),
        SystemdHardeningValue::I32(_) => SystemdHardeningReadbackValue::I32(0),
        SystemdHardeningValue::StringArray(_) => {
            SystemdHardeningReadbackValue::StringArray(vec!["not-native".to_owned()])
        }
    }
}

#[test]
fn requested_bundle_excludes_dynamic_properties() {
    let names = TransientUnitHardening::requested_properties()
        .iter()
        .map(|property| property.name())
        .collect::<Vec<_>>();
    for omitted in [
        "RootDirectory",
        "BindReadOnlyPaths",
        "RootImage",
        "RootHash",
        "RootHashSignature",
        "RootImagePolicy",
        "SystemCallFilter",
        "RestrictAddressFamilies",
        "ExtraFileDescriptors",
    ] {
        assert!(!names.contains(&omitted));
    }
}

#[test]
fn public_error_has_a_closed_diagnostic_message() {
    assert_eq!(
        TransientUnitHardeningError::ReadbackMismatch.to_string(),
        "systemd transient-unit hardening readback differs from the prescribed bundle"
    );
}

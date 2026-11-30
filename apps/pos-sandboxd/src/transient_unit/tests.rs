use std::{error::Error, fs::File, os::fd::OwnedFd as StdOwnedFd};

use crate::{
    ActivatedRootDirectory, CheckedRoot, LaunchMode, LauncherSource, SystemCallFilter,
    SystemdDynamicPropertyKind, SystemdManagerReadback, SystemdManagerReadbackOnlyProperty,
    SystemdServiceLimits, SystemdServiceLimitsError, SystemdTransientUnitNumericValue,
    SystemdTransientUnitProperty, SystemdTransientUnitPropertyKind, SystemdTransientUnitReadback,
    SystemdTransientUnitReadbackValue, SystemdTransientUnitValue, TransientUnitLaunchInputs,
    TransientUnitRequest, TransientUnitRequestError,
};
use pos_conformance::SandboxSyscallSetV1;
use pos_reference::sandbox_provider_protocol::{
    LaunchParameters, SandboxArchitecture, SandboxLimit,
};
use zbus::{
    wire::{serialized::Context, to_bytes, LE},
    OwnedFd, Type,
};

const X86_64: &[u8] = include_bytes!(
    "../../../../crates/pos-conformance/vectors/systemd-provider-v260.2/systemd-v260.2-x86_64.scs1.cbor"
);

const EXPECTED_PROPERTY_NAMES: [&str; 52] = [
    "Type",
    "RootDirectory",
    "BindReadOnlyPaths",
    "DynamicUser",
    "NoNewPrivileges",
    "PrivateDevices",
    "PrivateIPC",
    "PrivateMounts",
    "PrivateNetwork",
    "PrivatePIDs",
    "PrivateUsersEx",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "ProtectSystem",
    "ProtectHome",
    "ProtectControlGroupsEx",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectClock",
    "ProtectHostname",
    "ProtectProc",
    "ProcSubset",
    "RestrictNamespaces",
    "RestrictSUIDSGID",
    "RestrictRealtime",
    "LockPersonality",
    "SystemCallArchitectures",
    "SystemCallFilter",
    "RestrictAddressFamilies",
    "UMask",
    "KillMode",
    "SendSIGKILL",
    "StandardInput",
    "StandardOutput",
    "StandardError",
    "MemoryMax",
    "MemorySwapMax",
    "TasksMax",
    "CPUQuotaPerSecUSec",
    "RuntimeMaxUSec",
    "LimitNOFILE",
    "LimitFSIZE",
    "FileDescriptorStoreMax",
    "ExtraFileDescriptors",
    "TemporaryFileSystem",
    "ExecStart",
    "ExecStopPost",
    "TimeoutStopUSec",
    "StandardInputFileDescriptor",
    "StandardOutputFileDescriptor",
    "StandardErrorFileDescriptor",
];

#[test]
fn local_request_has_the_exact_ordered_dynamic_properties_and_dbus_signatures(
) -> Result<(), Box<dyn Error>> {
    let request = request(LaunchMode::Local {
        host_service: descriptor()?,
    })?;
    let properties = request.requested_properties();
    assert_eq!(
        properties
            .iter()
            .map(SystemdTransientUnitProperty::name)
            .collect::<Vec<_>>(),
        EXPECTED_PROPERTY_NAMES
    );
    assert_eq!(properties[1].dbus_signature(), "s");
    assert_eq!(properties[0].dbus_signature(), "s");
    assert_eq!(properties[2].dbus_signature(), "a(ssbt)");
    assert_eq!(properties[28].dbus_signature(), "(bas)");
    assert_eq!(properties[29].dbus_signature(), "(bas)");
    for property in &properties[36..43] {
        assert_eq!(property.dbus_signature(), "t");
    }
    assert_eq!(properties[43].dbus_signature(), "u");
    assert_eq!(properties[44].dbus_signature(), "a(hs)");

    match properties[1].value() {
        SystemdTransientUnitValue::RootDirectory(value) => {
            let encoded = to_bytes(Context::new(LE, 0), value)?;
            let (decoded, consumed): (String, usize) = encoded.deserialize()?;
            assert_eq!(decoded, *value);
            assert_eq!(consumed, encoded.len());
            assert_eq!(value, "/run/pigloros/attempt-42/root");
        }
        _value => return Err("RootDirectory must have a string value".into()),
    }
    match properties[2].value() {
        SystemdTransientUnitValue::BindReadOnlyPaths(value) => {
            let encoded = to_bytes(Context::new(LE, 0), value)?;
            let (decoded, consumed): (Vec<(String, String, bool, u64)>, usize) =
                encoded.deserialize()?;
            assert_eq!(decoded, *value);
            assert_eq!(consumed, encoded.len());
            assert_eq!(
                value,
                &[(
                    "/usr/lib/pigloros/release-launcher".to_owned(),
                    "/.pigloros/release-launcher".to_owned(),
                    false,
                    0,
                )]
            );
        }
        _value => return Err("BindReadOnlyPaths must have an a(ssbt) value".into()),
    }
    match properties[29].value() {
        SystemdTransientUnitValue::RestrictAddressFamilies(value) => {
            let encoded = to_bytes(Context::new(LE, 0), value)?;
            let (decoded, consumed): ((bool, Vec<String>), usize) = encoded.deserialize()?;
            assert_eq!(decoded, *value);
            assert_eq!(consumed, encoded.len());
            assert_eq!(value, &(true, vec!["AF_UNIX".to_owned()]));
        }
        _value => return Err("RestrictAddressFamilies must have a (bas) value".into()),
    }
    match properties[28].value() {
        SystemdTransientUnitValue::SystemCallFilter(value) => {
            let encoded = to_bytes(Context::new(LE, 0), value)?;
            let (decoded, consumed): ((bool, Vec<String>), usize) = encoded.deserialize()?;
            assert_eq!(decoded, *value);
            assert_eq!(consumed, encoded.len());
        }
        _value => return Err("SystemCallFilter must have a (bas) value".into()),
    }
    match properties[43].value() {
        SystemdTransientUnitValue::Numeric(
            SystemdTransientUnitNumericValue::FileDescriptorStoreMax(value),
        ) => {
            let encoded = to_bytes(Context::new(LE, 0), value)?;
            let (decoded, consumed): (u32, usize) = encoded.deserialize()?;
            assert_eq!(decoded, *value);
            assert_eq!(*value, 0);
            assert_eq!(consumed, encoded.len());
        }
        _value => return Err("FileDescriptorStoreMax must have a u value".into()),
    }
    match properties[44].value() {
        SystemdTransientUnitValue::ExtraFileDescriptors(value) => {
            assert_eq!(
                <Vec<(OwnedFd, String)> as Type>::SIGNATURE.to_string(),
                "a(hs)"
            );
            assert_eq!(value.len(), 2);
            assert_eq!(value[0].1, "piglor-host-service-v1");
            assert_eq!(value[1].1, "piglor-release-v1");
            let encoded = to_bytes(Context::new(LE, 0), value)?;
            let (decoded, consumed): (Vec<(OwnedFd, String)>, usize) = encoded.deserialize()?;
            assert_eq!(decoded.len(), 2);
            assert_eq!(decoded[0].1, "piglor-host-service-v1");
            assert_eq!(decoded[1].1, "piglor-release-v1");
            assert_eq!(consumed, encoded.len());
        }
        _value => return Err("ExtraFileDescriptors must have an a(hs) value".into()),
    }
    Ok(())
}

#[test]
fn work_mount_property_has_the_exact_dbus_encoding() -> Result<(), Box<dyn Error>> {
    let request = request(LaunchMode::AirGapped)?;
    let properties = request.requested_properties();
    assert_eq!(properties[45].dbus_signature(), "a(ss)");
    match properties[45].value() {
        SystemdTransientUnitValue::TemporaryFileSystem(value) => {
            assert_eq!(
                <Vec<(String, String)> as Type>::SIGNATURE.to_string(),
                "a(ss)"
            );
            let encoded = to_bytes(Context::new(LE, 0), value)?;
            let (decoded, consumed): (Vec<(String, String)>, usize) = encoded.deserialize()?;
            assert_eq!(decoded, *value);
            assert_eq!(consumed, encoded.len());
            assert_eq!(
                value,
                &[(
                    "/work".to_owned(),
                    "size=1000,nosuid,nodev,noexec".to_owned()
                )]
            );
        }
        _value => return Err("TemporaryFileSystem must have an a(ss) value".into()),
    }
    Ok(())
}

fn exec_start(request: &TransientUnitRequest) -> Vec<(String, Vec<String>, bool)> {
    request
        .requested_properties()
        .iter()
        .find_map(|property| match property.value() {
            SystemdTransientUnitValue::ExecCommands(commands) => Some(commands.clone()),
            _other => None,
        })
        .unwrap_or_default()
}

fn decode_hex(text: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16))
        .collect()
}

/// The `ExecStopPost=` command is the launcher in its `terminal-hold` mode, with the ignore-failure
/// flag, right after `ExecStart=` (proposed ADR-069 R17-E7).
#[test]
fn exec_stop_post_is_the_terminal_hold_after_exec_start() -> Result<(), Box<dyn Error>> {
    let request = request(LaunchMode::AirGapped)?;
    let properties = request.requested_properties();
    assert_eq!(properties[46].name(), "ExecStart");
    assert_eq!(properties[47].name(), "ExecStopPost");
    assert_eq!(properties[47].dbus_signature(), "a(sasb)");
    let SystemdTransientUnitValue::ExecCommands(commands) = properties[47].value() else {
        return Err("ExecStopPost must hold a command list".into());
    };
    let launcher = "/.pigloros/release-launcher".to_owned();
    assert_eq!(
        commands,
        &[(
            launcher.clone(),
            vec![launcher, "terminal-hold".to_owned()],
            true
        )]
    );
    // The hold's own failure is ignored; the start command's is not.
    assert!(exec_start(&request).iter().all(|command| !command.2));
    Ok(())
}

/// The stop timeout is pinned at twice the hold's own limit, so the hold ends first and a lost
/// broker never wedges the unit for systemd's default (proposed ADR-069 R17-E7).
#[test]
fn the_stop_timeout_is_pinned_above_the_holds_own_limit() -> Result<(), Box<dyn Error>> {
    let request = request(LaunchMode::AirGapped)?;
    let property = &request.requested_properties()[48];
    assert_eq!(property.name(), "TimeoutStopUSec");
    assert_eq!(property.dbus_signature(), "t");
    assert!(matches!(
        property.value(),
        SystemdTransientUnitValue::Numeric(SystemdTransientUnitNumericValue::U64(60_000_000))
    ));
    let hold_microseconds = u64::try_from(crate::launcher::TERMINAL_HOLD_LIMIT.as_micros())?;
    assert!(60_000_000 >= 2 * hold_microseconds);
    Ok(())
}

#[test]
fn exec_start_has_its_dbus_signature_and_the_exact_launcher_command() -> Result<(), Box<dyn Error>>
{
    let request = request(LaunchMode::AirGapped)?;
    let property = &request.requested_properties()[46];
    assert_eq!(property.name(), "ExecStart");
    assert_eq!(property.dbus_signature(), "a(sasb)");
    let commands = exec_start(&request);
    assert_eq!(
        <Vec<(String, Vec<String>, bool)> as Type>::SIGNATURE.to_string(),
        "a(sasb)"
    );
    let encoded = to_bytes(Context::new(LE, 0), &commands)?;
    let (decoded, consumed): (Vec<(String, Vec<String>, bool)>, usize) = encoded.deserialize()?;
    assert_eq!(decoded, commands);
    assert_eq!(consumed, encoded.len());
    Ok(())
}

#[test]
fn exec_start_runs_the_bound_launcher_in_launch_barrier_mode() -> Result<(), Box<dyn Error>> {
    let commands = exec_start(&request(LaunchMode::AirGapped)?);
    assert_eq!(commands.len(), 1);
    let (path, arguments, ignore_failure) = &commands[0];
    assert_eq!(path, "/.pigloros/release-launcher");
    assert!(!ignore_failure);
    assert_eq!(arguments[..2], [path.clone(), "launch-barrier".to_owned()]);
    assert_eq!(arguments.len(), 3);
    assert_eq!(arguments[2], arguments[2].to_ascii_lowercase());
    Ok(())
}

#[test]
fn the_launcher_argument_is_exactly_the_lpv1_record() -> Result<(), Box<dyn Error>> {
    let commands = exec_start(&request(LaunchMode::AirGapped)?);
    let bytes = decode_hex(&commands[0].1[2])?;
    let parameters = LaunchParameters::from_canonical_cbor(&bytes)?;
    assert_eq!(parameters.attempt_id, crate::test_fixtures::ATTEMPT);
    assert_eq!(parameters.to_canonical_cbor()?, bytes);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn the_launcher_mode_argument_is_the_launchers_own() {
    assert_eq!(
        super::LAUNCH_BARRIER_ARGUMENT,
        crate::launcher::LAUNCH_BARRIER_MODE
    );
}

#[test]
fn verifier_rejects_a_substituted_exec_start() -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::AirGapped)?;
    let exact = exact_readback(&request, &authority.expected_effective_names);
    assert_eq!(request.verify_readback(&exact), Ok(()));
    let commands = exec_start(&request);
    let mut other_argument = commands.clone();
    other_argument[0].1[2].push('0');
    let mut other_path = commands.clone();
    other_path[0].0 = "/usr/bin/elsewhere".to_owned();
    let mut tolerant = commands;
    tolerant[0].2 = true;
    for substituted in [other_argument, other_path, tolerant, Vec::new()] {
        let mut readback = exact.clone();
        readback[46] = SystemdTransientUnitReadback::new(
            "ExecStart",
            SystemdTransientUnitReadbackValue::ExecCommands(substituted),
        );
        assert_eq!(
            request.verify_readback(&readback),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    Ok(())
}

/// The `ExecStopPost=` command of `request`.
fn exec_stop_post(request: &TransientUnitRequest) -> Vec<(String, Vec<String>, bool)> {
    request
        .requested_properties()
        .iter()
        .filter_map(|property| match property.value() {
            SystemdTransientUnitValue::ExecCommands(commands) => Some(commands.clone()),
            _other => None,
        })
        .nth(1)
        .unwrap_or_default()
}

/// Any other path, argument vector, ignore-failure flag or command list read back for
/// `ExecStopPost=` is refused, as for `ExecStart=`: a hold that is not the launcher's own, or that
/// can change the unit's result, must not pass (proposed ADR-069 R17-E7).
#[test]
fn verifier_rejects_a_substituted_exec_stop_post() -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::AirGapped)?;
    let exact = exact_readback(&request, &authority.expected_effective_names);
    assert_eq!(request.verify_readback(&exact), Ok(()));
    let commands = exec_stop_post(&request);
    let mut other_argument = commands.clone();
    other_argument[0].1[1] = "launch-barrier".to_owned();
    let mut extra_argument = commands.clone();
    extra_argument[0].1.push("0".to_owned());
    let mut other_path = commands.clone();
    other_path[0].0 = "/usr/bin/elsewhere".to_owned();
    let mut strict = commands.clone();
    strict[0].2 = false;
    let mut twice = commands.clone();
    twice.extend(commands);
    for substituted in [
        other_argument,
        extra_argument,
        other_path,
        strict,
        twice,
        Vec::new(),
    ] {
        let mut readback = exact.clone();
        readback[47] = SystemdTransientUnitReadback::new(
            "ExecStopPost",
            SystemdTransientUnitReadbackValue::ExecCommands(substituted),
        );
        assert_eq!(
            request.verify_readback(&readback),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    Ok(())
}

/// A stop timeout other than the pinned one, or of another type, is refused.
#[test]
fn verifier_rejects_a_substituted_stop_timeout() -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::AirGapped)?;
    let exact = exact_readback(&request, &authority.expected_effective_names);
    for substituted in [
        SystemdTransientUnitReadbackValue::U64(90_000_000),
        SystemdTransientUnitReadbackValue::U64(0),
        SystemdTransientUnitReadbackValue::U32(60_000_000),
    ] {
        let mut readback = exact.clone();
        readback[48] = SystemdTransientUnitReadback::new("TimeoutStopUSec", substituted);
        assert_eq!(
            request.verify_readback(&readback),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    Ok(())
}

#[test]
fn only_list_kinds_clone_without_descriptors() {
    assert!(SystemdTransientUnitValue::RootDirectory(String::new())
        .clone_lists()
        .is_err());
    assert!(SystemdTransientUnitValue::ExecCommands(Vec::new())
        .clone_lists()
        .is_ok());
}

#[test]
fn work_mount_is_sized_by_elm1_work_bytes_and_absent_at_zero() -> Result<(), Box<dyn Error>> {
    for (work_bytes, expected) in [
        (
            4_096,
            vec![(
                "/work".to_owned(),
                "size=4096,nosuid,nodev,noexec".to_owned(),
            )],
        ),
        (0, Vec::new()),
    ] {
        let mut limits = complete_effective_limits();
        limits[9].value = work_bytes;
        let request = request_with_limits(LaunchMode::AirGapped, &limits)?;
        match request.requested_properties()[45].value() {
            SystemdTransientUnitValue::TemporaryFileSystem(value) => assert_eq!(value, &expected),
            _value => return Err("TemporaryFileSystem must have an a(ss) value".into()),
        }
    }
    Ok(())
}

#[test]
fn verifier_rejects_a_substituted_work_mount() -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::AirGapped)?;
    let exact = exact_readback(&request, &authority.expected_effective_names);
    assert_eq!(request.verify_readback(&exact), Ok(()));
    for substituted in [
        Vec::new(),
        vec![(
            "/work".to_owned(),
            "size=1001,nosuid,nodev,noexec".to_owned(),
        )],
        vec![("/work".to_owned(), "size=1000,nosuid,nodev".to_owned())],
        vec![(
            "/tmp".to_owned(),
            "size=1000,nosuid,nodev,noexec".to_owned(),
        )],
        vec![
            (
                "/work".to_owned(),
                "size=1000,nosuid,nodev,noexec".to_owned(),
            ),
            ("/tmp".to_owned(), "size=1".to_owned()),
        ],
    ] {
        let mut readback = exact.clone();
        readback[45] = SystemdTransientUnitReadback::new(
            "TemporaryFileSystem",
            SystemdTransientUnitReadbackValue::TemporaryFileSystem(substituted),
        );
        assert_eq!(
            request.verify_readback(&readback),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    let mut mistyped = exact;
    mistyped[45] = SystemdTransientUnitReadback::new(
        "TemporaryFileSystem",
        SystemdTransientUnitReadbackValue::StringArray(vec!["/work".to_owned()]),
    );
    assert_eq!(
        request.verify_readback(&mistyped),
        Err(TransientUnitRequestError::ReadbackMismatch)
    );
    Ok(())
}

#[test]
fn elm1_service_limit_values_have_exact_dbus_encoding() -> Result<(), Box<dyn Error>> {
    let request = request(LaunchMode::AirGapped)?;
    let properties = request.requested_properties();
    for (property, expected) in
        properties[36..43]
            .iter()
            .zip([134_217_728, 0, 16, 500_000, 5_000_000, 64, 4_096])
    {
        match property.value() {
            SystemdTransientUnitValue::Numeric(SystemdTransientUnitNumericValue::U64(value)) => {
                let encoded = to_bytes(Context::new(LE, 0), value)?;
                let (decoded, consumed): (u64, usize) = encoded.deserialize()?;
                assert_eq!(decoded, expected);
                assert_eq!(decoded, *value);
                assert_eq!(consumed, encoded.len());
            }
            _value => return Err("systemd service limit must have a t value".into()),
        }
    }
    Ok(())
}

#[test]
fn non_local_modes_have_only_the_release_descriptor_and_no_network_families(
) -> Result<(), Box<dyn Error>> {
    for mode in [LaunchMode::AirGapped, LaunchMode::Replay, LaunchMode::Fork] {
        let request = request(mode)?;
        let properties = request.requested_properties();
        match properties[29].value() {
            SystemdTransientUnitValue::RestrictAddressFamilies(value) => {
                assert_eq!(value, &(true, Vec::new()));
                let encoded = to_bytes(Context::new(LE, 0), value)?;
                let (decoded, consumed): ((bool, Vec<String>), usize) = encoded.deserialize()?;
                assert_eq!(decoded, *value);
                assert_eq!(consumed, encoded.len());
            }
            _value => return Err("RestrictAddressFamilies must have a (bas) value".into()),
        }
        match properties[44].value() {
            SystemdTransientUnitValue::ExtraFileDescriptors(value) => {
                assert_eq!(value.len(), 1);
                assert_eq!(value[0].1, "piglor-release-v1");
                let encoded = to_bytes(Context::new(LE, 0), value)?;
                let (decoded, consumed): (Vec<(OwnedFd, String)>, usize) = encoded.deserialize()?;
                assert_eq!(decoded.len(), 1);
                assert_eq!(decoded[0].1, "piglor-release-v1");
                assert_eq!(consumed, encoded.len());
            }
            _value => return Err("ExtraFileDescriptors must have an a(hs) value".into()),
        }
    }
    Ok(())
}

#[test]
fn swapped_descriptor_name_and_fd_shape_is_rejected_before_transport() -> Result<(), Box<dyn Error>>
{
    let swapped = vec![("piglor-release-v1".to_owned(), descriptor()?)];
    assert_eq!(
        <Vec<(String, OwnedFd)> as Type>::SIGNATURE.to_string(),
        "a(sh)"
    );
    assert_ne!(
        <Vec<(String, OwnedFd)> as Type>::SIGNATURE,
        <Vec<(OwnedFd, String)> as Type>::SIGNATURE
    );
    let encoded = to_bytes(Context::new(LE, 0), &swapped)?;
    let rejected: zbus::Result<(Vec<(OwnedFd, String)>, usize)> = encoded.deserialize();
    assert!(rejected.is_err());
    Ok(())
}

#[test]
fn only_normalized_bounded_provider_paths_can_compile() {
    for path in [
        "relative/root",
        "/",
        "/run",
        "/run//attempt/root",
        "/run/./attempt/root",
        "/run/attempt/../root",
        "/run/attempt/root/",
        "/run/attempt\0/root",
    ] {
        assert_eq!(
            ActivatedRootDirectory::new(path),
            Err(TransientUnitRequestError::InvalidRootDirectory)
        );
    }
    let oversized = format!("/run/{}", "a".repeat(4091));
    assert_eq!(
        ActivatedRootDirectory::new(oversized),
        Err(TransientUnitRequestError::InvalidRootDirectory)
    );
    for path in [
        "relative/launcher",
        "/usr//lib/launcher",
        "/usr/lib/../launcher",
    ] {
        assert_eq!(
            LauncherSource::new(path),
            Err(TransientUnitRequestError::InvalidLauncherSource)
        );
    }
    let oversized_launcher = format!("/{}", "a".repeat(4095));
    assert_eq!(
        LauncherSource::new(oversized_launcher),
        Err(TransientUnitRequestError::InvalidLauncherSource)
    );
}

#[test]
fn verifier_rejects_reordered_missing_extra_and_request_readback_substitutions(
) -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::Local {
        host_service: descriptor()?,
    })?;
    let readback = exact_readback(&request, &authority.expected_effective_names);
    assert!(matches!(
        readback[0].value(),
        SystemdTransientUnitReadbackValue::Static(_)
    ));
    assert_eq!(request.verify_readback(&readback), Ok(()));

    let mut missing = readback.clone();
    missing.pop();
    let mut extra = readback.clone();
    extra.push(readback[0].clone());
    let mut reordered = readback.clone();
    reordered.swap(1, 2);
    let mut syscall_request_as_readback = readback;
    syscall_request_as_readback[28] = SystemdTransientUnitReadback::new(
        "SystemCallFilter",
        SystemdTransientUnitReadbackValue::BoolStringArray((true, authority.requested_names)),
    );
    let mut mistyped_root = exact_readback(&request, &authority.expected_effective_names);
    mistyped_root[1] = SystemdTransientUnitReadback::new(
        "RootDirectory",
        SystemdTransientUnitReadbackValue::BoolStringArray((true, Vec::new())),
    );
    let mut nonzero_descriptor_store =
        exact_readback(&request, &authority.expected_effective_names);
    nonzero_descriptor_store[43] = SystemdTransientUnitReadback::new(
        "FileDescriptorStoreMax",
        SystemdTransientUnitReadbackValue::U32(1),
    );
    let mut missing_descriptor = exact_readback(&request, &authority.expected_effective_names);
    missing_descriptor[44] = SystemdTransientUnitReadback::new(
        "ExtraFileDescriptors",
        SystemdTransientUnitReadbackValue::StringArray(Vec::new()),
    );
    let mut extra_descriptor = exact_readback(&request, &authority.expected_effective_names);
    extra_descriptor[44] = SystemdTransientUnitReadback::new(
        "ExtraFileDescriptors",
        SystemdTransientUnitReadbackValue::StringArray(vec![
            "piglor-host-service-v1".to_owned(),
            "piglor-release-v1".to_owned(),
            "unexpected".to_owned(),
        ]),
    );
    let mut reordered_descriptor = exact_readback(&request, &authority.expected_effective_names);
    reordered_descriptor[44] = SystemdTransientUnitReadback::new(
        "ExtraFileDescriptors",
        SystemdTransientUnitReadbackValue::StringArray(vec![
            "piglor-release-v1".to_owned(),
            "piglor-host-service-v1".to_owned(),
        ]),
    );
    for mutated in [
        missing,
        extra,
        reordered,
        syscall_request_as_readback,
        mistyped_root,
        nonzero_descriptor_store,
        missing_descriptor,
        extra_descriptor,
        reordered_descriptor,
    ] {
        assert_eq!(
            request.verify_readback(&mutated),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    Ok(())
}

#[test]
fn verifier_rejects_the_wrong_address_family_or_allow_list_mode() -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::Local {
        host_service: descriptor()?,
    })?;
    for value in [
        (false, vec!["AF_UNIX".to_owned()]),
        (true, Vec::new()),
        (true, vec!["AF_INET".to_owned()]),
    ] {
        let mut readback = exact_readback(&request, &authority.expected_effective_names);
        readback[29] = SystemdTransientUnitReadback::new(
            "RestrictAddressFamilies",
            SystemdTransientUnitReadbackValue::BoolStringArray(value),
        );
        assert_eq!(
            request.verify_readback(&readback),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    Ok(())
}

#[test]
fn manager_only_root_image_policy_is_not_a_request_property() -> Result<(), Box<dyn Error>> {
    let request = request(LaunchMode::AirGapped)?;
    assert_eq!(
        SystemdManagerReadbackOnlyProperty::RootImagePolicy.name(),
        "RootImagePolicy"
    );
    assert_eq!(
        SystemdManagerReadbackOnlyProperty::RootImagePolicy.dbus_signature(),
        "s"
    );
    assert!(request
        .requested_properties()
        .iter()
        .all(|property| property.name() != "RootImagePolicy"));
    let readback = SystemdManagerReadback::new(
        SystemdManagerReadbackOnlyProperty::RootImagePolicy,
        "root=verity+signed",
    );
    assert_eq!(
        readback.property(),
        SystemdManagerReadbackOnlyProperty::RootImagePolicy
    );
    assert_eq!(readback.value(), "root=verity+signed");
    let root_image_policy = readback.value().to_owned();
    let encoded = to_bytes(Context::new(LE, 0), &root_image_policy)?;
    let (decoded, consumed): (String, usize) = encoded.deserialize()?;
    assert_eq!(decoded, readback.value());
    assert_eq!(consumed, encoded.len());
    Ok(())
}

#[test]
fn service_limits_require_the_complete_ordered_elm1_and_exact_systemd_values() {
    let source = complete_effective_limits();
    assert!(SystemdServiceLimits::from_effective_limits(&source).is_ok());

    let mut missing = source.clone();
    missing.pop();
    let mut duplicate = source.clone();
    duplicate[16].limit_id = 15;
    let mut unknown = source.clone();
    unknown[16].limit_id = 17;
    let mut reordered = source.clone();
    reordered.swap(0, 1);
    for invalid in [missing, duplicate, unknown, reordered] {
        assert_eq!(
            SystemdServiceLimits::from_effective_limits(&invalid),
            Err(SystemdServiceLimitsError::InvalidEffectiveLimits)
        );
    }

    for limit_id in [0, 2, 3, 4] {
        let mut zero = source.clone();
        zero[usize::from(limit_id)].value = 0;
        assert_eq!(
            SystemdServiceLimits::from_effective_limits(&zero),
            Err(SystemdServiceLimitsError::UnenforceableLimit(limit_id))
        );
    }
    for limit_id in 0..=6 {
        let mut infinite = source.clone();
        infinite[usize::from(limit_id)].value = u64::MAX;
        assert_eq!(
            SystemdServiceLimits::from_effective_limits(&infinite),
            Err(SystemdServiceLimitsError::UnenforceableLimit(limit_id))
        );
    }
    let mut unbounded_work = source.clone();
    unbounded_work[9].value = u64::MAX;
    assert_eq!(
        SystemdServiceLimits::from_effective_limits(&unbounded_work),
        Err(SystemdServiceLimitsError::UnenforceableLimit(9))
    );
    let mut overflow = source.clone();
    overflow[4].value = u64::MAX / 1_000 + 1;
    assert_eq!(
        SystemdServiceLimits::from_effective_limits(&overflow),
        Err(SystemdServiceLimitsError::WatchdogOverflow)
    );

    // Only the systemd-enforced ids and WorkBytes treat u64::MAX as infinity.
    let mut unbounded_elsewhere = source.clone();
    for limit_id in [7, 8, 10, 11, 12, 13, 14, 15, 16] {
        unbounded_elsewhere[limit_id].value = u64::MAX;
    }
    assert!(SystemdServiceLimits::from_effective_limits(&unbounded_elsewhere).is_ok());

    let mut permitted_zero = source;
    for limit_id in [1, 5, 6, 9] {
        permitted_zero[limit_id].value = 0;
    }
    assert!(SystemdServiceLimits::from_effective_limits(&permitted_zero).is_ok());
}

#[test]
fn cpu_shares_systemd_would_raise_are_refused_at_compile_time() {
    let source = complete_effective_limits();
    for (per_million, accepted) in [
        (1, false),
        (999, false),
        (1_000, true),
        (1_001, false),
        (3_000, false),
        (5_000, true),
        (8_000, true),
        (9_999, false),
        (10_000, true),
        (10_001, true),
        (1_000_000, true),
        (u64::MAX - 1, true),
    ] {
        let mut limits = source.clone();
        limits[3].value = per_million;
        let compiled = SystemdServiceLimits::from_effective_limits(&limits);
        if accepted {
            assert!(compiled.is_ok(), "{per_million}");
        } else {
            assert_eq!(
                compiled,
                Err(SystemdServiceLimitsError::UnenforceableLimit(3)),
                "{per_million}"
            );
        }
    }
}

#[test]
fn verifier_rejects_any_substituted_or_mistyped_service_limit() -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::AirGapped)?;
    let mut missing = exact_readback(&request, &authority.expected_effective_names);
    missing.remove(33);
    let mut extra = exact_readback(&request, &authority.expected_effective_names);
    let duplicated = extra[36].clone();
    extra.insert(34, duplicated);
    let mut reordered = exact_readback(&request, &authority.expected_effective_names);
    reordered.swap(33, 34);
    for readback in [missing, extra, reordered] {
        assert_eq!(
            request.verify_readback(&readback),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    for index in 36..43 {
        let mut readback = exact_readback(&request, &authority.expected_effective_names);
        readback[index] = SystemdTransientUnitReadback::new(
            EXPECTED_PROPERTY_NAMES[index],
            SystemdTransientUnitReadbackValue::U64(u64::MAX),
        );
        assert_eq!(
            request.verify_readback(&readback),
            Err(TransientUnitRequestError::ReadbackMismatch)
        );
    }
    let mut mistyped = exact_readback(&request, &authority.expected_effective_names);
    mistyped[36] = SystemdTransientUnitReadback::new(
        "MemoryMax",
        SystemdTransientUnitReadbackValue::U32(134_217_728),
    );
    assert_eq!(
        request.verify_readback(&mistyped),
        Err(TransientUnitRequestError::ReadbackMismatch)
    );
    Ok(())
}

fn filter() -> Result<SystemCallFilter, Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    Ok(SystemCallFilter::from_selected_record(
        X86_64,
        authority.syscall_set_digest,
        SandboxArchitecture::X86_64,
    )?)
}

fn root_and_launcher() -> Result<(CheckedRoot, LauncherSource), Box<dyn Error>> {
    let root = ActivatedRootDirectory::new("/run/pigloros/attempt-42/root")?;
    Ok((
        CheckedRoot::for_test(root)?,
        LauncherSource::new("/usr/lib/pigloros/release-launcher")?,
    ))
}

fn inputs(mode: LaunchMode) -> Result<TransientUnitLaunchInputs, Box<dyn Error>> {
    let (root, launcher) = root_and_launcher()?;
    let (release, stdio) = unit_descriptors()?;
    Ok(TransientUnitLaunchInputs::new(
        root,
        launcher,
        mode,
        release,
        crate::test_fixtures::invocation()?,
        stdio,
    ))
}

/// The release descriptor and the standard descriptors of a unit no adapter
/// runs under.
fn unit_descriptors() -> Result<(OwnedFd, crate::UnitStdio), Box<dyn Error>> {
    Ok((descriptor()?, crate::UnitStdio::for_test()?))
}

fn request(mode: LaunchMode) -> Result<TransientUnitRequest, Box<dyn Error>> {
    request_with_limits(mode, &complete_effective_limits())
}

fn request_with_limits(
    mode: LaunchMode,
    effective_limits: &[SandboxLimit],
) -> Result<TransientUnitRequest, Box<dyn Error>> {
    let limits = SystemdServiceLimits::from_effective_limits(effective_limits)?;
    Ok(TransientUnitRequest::compile(
        inputs(mode)?,
        filter()?,
        &limits,
    ))
}

fn complete_effective_limits() -> Vec<SandboxLimit> {
    (0..=16)
        .map(|limit_id| SandboxLimit {
            limit_id,
            value: match limit_id {
                0 => 134_217_728,
                1 => 0,
                2 => 16,
                3 => 500_000,
                4 => 5_000,
                5 => 64,
                6 => 4_096,
                _ => 1_000,
            },
        })
        .collect()
}

fn descriptor() -> Result<OwnedFd, std::io::Error> {
    File::open("/dev/null").map(|file| OwnedFd::from(StdOwnedFd::from(file)))
}

fn exact_readback(
    request: &TransientUnitRequest,
    expected_system_calls: &[String],
) -> Vec<SystemdTransientUnitReadback> {
    request
        .requested_properties()
        .iter()
        .map(|property| {
            let value = match property.value() {
                SystemdTransientUnitValue::Static(value) => {
                    SystemdTransientUnitReadbackValue::Static((*value).into())
                }
                SystemdTransientUnitValue::RootDirectory(value) => {
                    SystemdTransientUnitReadbackValue::String(value.clone())
                }
                SystemdTransientUnitValue::BindReadOnlyPaths(value) => {
                    SystemdTransientUnitReadbackValue::BindReadOnlyPaths(value.clone())
                }
                SystemdTransientUnitValue::SystemCallFilter(_) => {
                    SystemdTransientUnitReadbackValue::BoolStringArray((
                        true,
                        expected_system_calls.to_vec(),
                    ))
                }
                SystemdTransientUnitValue::RestrictAddressFamilies(value) => {
                    SystemdTransientUnitReadbackValue::BoolStringArray(value.clone())
                }
                SystemdTransientUnitValue::Numeric(SystemdTransientUnitNumericValue::U64(
                    value,
                )) => SystemdTransientUnitReadbackValue::U64(*value),
                SystemdTransientUnitValue::ExtraFileDescriptors(value) => {
                    SystemdTransientUnitReadbackValue::StringArray(
                        value.iter().map(|(_, name)| name.clone()).collect(),
                    )
                }
                SystemdTransientUnitValue::Numeric(
                    SystemdTransientUnitNumericValue::FileDescriptorStoreMax(value),
                ) => SystemdTransientUnitReadbackValue::U32(*value),
                SystemdTransientUnitValue::TemporaryFileSystem(value) => {
                    SystemdTransientUnitReadbackValue::TemporaryFileSystem(value.clone())
                }
                SystemdTransientUnitValue::ExecCommands(value) => {
                    SystemdTransientUnitReadbackValue::ExecCommands(value.clone())
                }
                // `…FileDescriptorName` reads back empty (ADR-069 R10 §4.3).
                SystemdTransientUnitValue::StandardDescriptor(_) => {
                    SystemdTransientUnitReadbackValue::String(String::new())
                }
            };
            SystemdTransientUnitReadback::new(property.name(), value)
        })
        .collect()
}

#[test]
fn property_clone_propagates_value_failure() {
    let result = SystemdTransientUnitProperty::from_cloned_value(
        SystemdTransientUnitPropertyKind::Dynamic(
            SystemdDynamicPropertyKind::FileDescriptorStoreMax,
        ),
        Err(zbus::Error::IncorrectType),
    );
    assert!(matches!(result, Err(zbus::Error::IncorrectType)));
}

/// Every dynamic kind with the name systemd gives it.
fn pinned_names() -> [(SystemdDynamicPropertyKind, &'static str); 14] {
    [
        (SystemdDynamicPropertyKind::RootDirectory, "RootDirectory"),
        (
            SystemdDynamicPropertyKind::BindReadOnlyPaths,
            "BindReadOnlyPaths",
        ),
        (
            SystemdDynamicPropertyKind::SystemCallFilter,
            "SystemCallFilter",
        ),
        (
            SystemdDynamicPropertyKind::RestrictAddressFamilies,
            "RestrictAddressFamilies",
        ),
        (
            SystemdDynamicPropertyKind::OperatingLimit(
                crate::SystemdOperatingLimitProperty::MemoryMax,
            ),
            "MemoryMax",
        ),
        (
            SystemdDynamicPropertyKind::FileDescriptorStoreMax,
            "FileDescriptorStoreMax",
        ),
        (
            SystemdDynamicPropertyKind::ExtraFileDescriptors,
            "ExtraFileDescriptors",
        ),
        (
            SystemdDynamicPropertyKind::TemporaryFileSystem,
            "TemporaryFileSystem",
        ),
        (SystemdDynamicPropertyKind::ExecStart, "ExecStart"),
        (SystemdDynamicPropertyKind::ExecStopPost, "ExecStopPost"),
        (
            SystemdDynamicPropertyKind::TimeoutStopUSec,
            "TimeoutStopUSec",
        ),
        (
            SystemdDynamicPropertyKind::StandardInputFileDescriptor,
            "StandardInputFileDescriptor",
        ),
        (
            SystemdDynamicPropertyKind::StandardOutputFileDescriptor,
            "StandardOutputFileDescriptor",
        ),
        (
            SystemdDynamicPropertyKind::StandardErrorFileDescriptor,
            "StandardErrorFileDescriptor",
        ),
    ]
}

/// Names every dynamic kind in one arm and no wildcard, so a new kind does not
/// compile until it is added here and to the pinned tables.
const fn is_dynamic_kind(kind: SystemdDynamicPropertyKind) -> bool {
    match kind {
        SystemdDynamicPropertyKind::RootDirectory
        | SystemdDynamicPropertyKind::BindReadOnlyPaths
        | SystemdDynamicPropertyKind::SystemCallFilter
        | SystemdDynamicPropertyKind::RestrictAddressFamilies
        | SystemdDynamicPropertyKind::OperatingLimit(_)
        | SystemdDynamicPropertyKind::FileDescriptorStoreMax
        | SystemdDynamicPropertyKind::ExtraFileDescriptors
        | SystemdDynamicPropertyKind::TemporaryFileSystem
        | SystemdDynamicPropertyKind::ExecStart
        | SystemdDynamicPropertyKind::ExecStopPost
        | SystemdDynamicPropertyKind::TimeoutStopUSec
        | SystemdDynamicPropertyKind::StandardInputFileDescriptor
        | SystemdDynamicPropertyKind::StandardOutputFileDescriptor
        | SystemdDynamicPropertyKind::StandardErrorFileDescriptor => true,
    }
}

#[test]
fn every_dynamic_kind_keeps_its_systemd_property_name() {
    for (kind, name) in pinned_names() {
        assert!(is_dynamic_kind(kind));
        assert_eq!(kind.name(), name);
    }
}

/// Every value kind with its D-Bus signature.
fn pinned_signatures() -> Vec<(SystemdTransientUnitValue, &'static str)> {
    vec![
        (
            SystemdTransientUnitValue::Static(crate::SystemdHardeningValue::Bool(true)),
            "b",
        ),
        (SystemdTransientUnitValue::RootDirectory(String::new()), "s"),
        (
            SystemdTransientUnitValue::BindReadOnlyPaths(Vec::new()),
            "a(ssbt)",
        ),
        (
            SystemdTransientUnitValue::SystemCallFilter((true, Vec::new())),
            "(bas)",
        ),
        (
            SystemdTransientUnitValue::RestrictAddressFamilies((true, Vec::new())),
            "(bas)",
        ),
        (
            SystemdTransientUnitValue::Numeric(
                SystemdTransientUnitNumericValue::FileDescriptorStoreMax(0),
            ),
            "u",
        ),
        (
            SystemdTransientUnitValue::ExtraFileDescriptors(Vec::new()),
            "a(hs)",
        ),
        (
            SystemdTransientUnitValue::TemporaryFileSystem(Vec::new()),
            "a(ss)",
        ),
        (
            SystemdTransientUnitValue::ExecCommands(Vec::new()),
            "a(sasb)",
        ),
        (SystemdTransientUnitValue::StandardDescriptor(None), "h"),
    ]
}

/// Names every value kind in one arm and no wildcard; see `is_dynamic_kind`.
const fn is_value_kind(value: &SystemdTransientUnitValue) -> bool {
    match value {
        SystemdTransientUnitValue::Static(_)
        | SystemdTransientUnitValue::RootDirectory(_)
        | SystemdTransientUnitValue::BindReadOnlyPaths(_)
        | SystemdTransientUnitValue::SystemCallFilter(_)
        | SystemdTransientUnitValue::RestrictAddressFamilies(_)
        | SystemdTransientUnitValue::Numeric(_)
        | SystemdTransientUnitValue::ExtraFileDescriptors(_)
        | SystemdTransientUnitValue::TemporaryFileSystem(_)
        | SystemdTransientUnitValue::ExecCommands(_)
        | SystemdTransientUnitValue::StandardDescriptor(_) => true,
    }
}

#[test]
fn every_value_kind_keeps_its_dbus_signature() {
    for (value, expected) in pinned_signatures() {
        assert!(is_value_kind(&value));
        let property = SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(
                SystemdDynamicPropertyKind::FileDescriptorStoreMax,
            ),
            value,
        );
        assert_eq!(property.dbus_signature(), expected);
    }
}

#[test]
fn the_two_name_list_kinds_clone_as_themselves() -> Result<(), zbus::Error> {
    let filter = SystemdTransientUnitValue::SystemCallFilter((true, vec!["read".to_owned()]));
    let families = SystemdTransientUnitValue::RestrictAddressFamilies((true, Vec::new()));
    assert!(matches!(
        filter.try_clone_for_submission()?,
        SystemdTransientUnitValue::SystemCallFilter(names) if names.1 == ["read"]
    ));
    assert!(matches!(
        families.try_clone_for_submission()?,
        SystemdTransientUnitValue::RestrictAddressFamilies(_)
    ));
    Ok(())
}

/// RQE1 `requested` (ADR-069 R9 §4.3): each value in its submitted shape, and
/// the descriptor array by name only.
#[test]
fn the_requested_configuration_is_the_submitted_values_with_descriptor_names_only(
) -> Result<(), Box<dyn Error>> {
    let request = request(LaunchMode::Local {
        host_service: descriptor()?,
    })?;
    let requested_names = filter()?.requested_property().1;
    let configuration = request.requested_configuration();
    let submitted = exact_readback(&request, &requested_names);
    assert_eq!(
        configuration
            .iter()
            .map(crate::RequestedConfigurationProperty::name)
            .collect::<Vec<_>>(),
        EXPECTED_PROPERTY_NAMES
    );
    for (recorded, value) in configuration.iter().zip(&submitted) {
        let expected = match value.value() {
            SystemdTransientUnitReadbackValue::StringArray(names)
                if recorded.name() == "ExtraFileDescriptors" =>
            {
                crate::RequestedConfigurationValue::DescriptorNames(names.clone())
            }
            _ if recorded.name().ends_with("FileDescriptor") => {
                crate::RequestedConfigurationValue::Descriptor
            }
            value => crate::RequestedConfigurationValue::Typed(value.clone()),
        };
        assert_eq!(*recorded.value(), expected, "{}", recorded.name());
    }
    assert_eq!(
        configuration[44].value(),
        &crate::RequestedConfigurationValue::DescriptorNames(vec![
            "piglor-host-service-v1".to_owned(),
            "piglor-release-v1".to_owned(),
        ])
    );
    Ok(())
}

/// The RQE1 of a verified start records the request as submitted and the
/// readback the verifier compared, sorted, with `RootImagePolicy` (ADR-069
/// R9 §4.3).
#[test]
fn a_verified_start_is_recorded_as_a_status_0_rqe1() -> Result<(), Box<dyn Error>> {
    use pos_reference::sandbox_provider_protocol::{
        DbusValue, RequestedConfigurationEvidence, RequestedConfigurationStatus,
    };
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    for local in [false, true] {
        let mode = if local {
            LaunchMode::Local {
                host_service: descriptor()?,
            }
        } else {
            LaunchMode::AirGapped
        };
        let request = request(mode)?;
        let readback = exact_readback(&request, &authority.expected_effective_names);
        request.verify_readback(&readback)?;
        let manager = SystemdManagerReadback::new(
            SystemdManagerReadbackOnlyProperty::RootImagePolicy,
            "root=verity+signed+absent",
        );
        let evidence = crate::verified_requested_configuration(
            [0x41; 16],
            [0x53; 32],
            &request.requested_configuration(),
            &readback,
            &manager,
        )?;
        let decoded =
            RequestedConfigurationEvidence::from_canonical_cbor(evidence.canonical_bytes())?;
        assert_eq!(decoded, evidence);
        let fields = evidence.fields();
        assert_eq!(
            (fields.attempt_id, fields.agr1_digest),
            ([0x41; 16], [0x53; 32])
        );
        assert_eq!(fields.status, RequestedConfigurationStatus::Verified);
        let requested = fields.requested.as_ref().ok_or("requested")?;
        let recorded = fields.readback.as_ref().ok_or("readback")?;
        // Every requested property, by name, length first.
        let mut names = request
            .requested_properties()
            .iter()
            .map(|property| property.name().to_owned())
            .collect::<Vec<_>>();
        names.sort_by(|left, right| (left.len(), left).cmp(&(right.len(), right)));
        assert_eq!(
            requested
                .iter()
                .map(|property| property.name.clone())
                .collect::<Vec<_>>(),
            names
        );
        assert_eq!(recorded.len(), requested.len() + 1);
        let value = |list: &[pos_reference::sandbox_provider_protocol::DbusProperty],
                     name: &str| {
            list.iter()
                .find(|property| property.name == name)
                .map(|property| property.value.clone())
        };
        assert_eq!(
            value(recorded, "RootImagePolicy"),
            Some(DbusValue::String("root=verity+signed+absent".to_owned()))
        );
        assert!(matches!(
            value(requested, "ExtraFileDescriptors"),
            Some(DbusValue::DescriptorNames(_))
        ));
        assert!(matches!(
            value(recorded, "ExtraFileDescriptors"),
            Some(DbusValue::StringArray(_))
        ));
        assert_eq!(
            value(recorded, "SystemCallFilter"),
            Some(DbusValue::FlaggedStrings(
                true,
                authority.expected_effective_names.clone()
            ))
        );
        for (name, code) in [
            ("RootDirectory", 1),
            ("BindReadOnlyPaths", 6),
            ("TasksMax", 2),
            ("FileDescriptorStoreMax", 3),
            ("TemporaryFileSystem", 7),
            ("ExecStart", 8),
            ("ExecStopPost", 8),
            ("TimeoutStopUSec", 2),
            ("NoNewPrivileges", 0),
            ("UMask", 3),
        ] {
            assert_eq!(
                value(recorded, name).map(|value| value.code()),
                Some(code),
                "{name}"
            );
        }
    }
    Ok(())
}

/// A start with no requested properties is no RQE1, so nothing can bind it.
#[test]
fn a_start_with_no_requested_properties_is_no_rqe1() -> Result<(), Box<dyn Error>> {
    use crate::RequestedConfiguration;
    let unit = crate::TransientServiceUnitName::from_attempt_id([0x41; 16])?;
    let started =
        crate::SystemdVerifiedStart::for_test(unit, "/org/freedesktop/systemd1/unit/attempt")?;
    assert_eq!(
        started
            .requested_configuration_evidence([0x41; 16], [0x53; 32])
            .map(|_| ()),
        Err(pos_reference::sandbox_provider_protocol::SandboxProviderProtocolError::FieldOutOfBounds)
    );
    Ok(())
}

/// The three standard descriptors are `h` values moved into the one
/// submission: afterwards the request holds no unit end (ADR-069 R10 §4.1).
#[test]
fn the_standard_descriptors_move_into_the_one_submission() -> Result<(), Box<dyn Error>> {
    let mut request = request(LaunchMode::AirGapped)?;
    let standard = |properties: &[SystemdTransientUnitProperty]| {
        properties[49..]
            .iter()
            .map(|property| match property.value() {
                SystemdTransientUnitValue::StandardDescriptor(descriptor) => {
                    Some(descriptor.is_some())
                }
                _other => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(standard(request.requested_properties()), [Some(true); 3]);
    for property in &request.requested_properties()[49..] {
        assert_eq!(property.dbus_signature(), "h");
    }
    let submitted = request.requested_properties_for_submission()?;
    assert_eq!(standard(&submitted), [Some(true); 3]);
    assert_eq!(standard(request.requested_properties()), [Some(false); 3]);
    // A second submission has no descriptor left to send.
    let again = request.requested_properties_for_submission()?;
    assert_eq!(standard(&again), [Some(false); 3]);
    // The other descriptors are still duplicated for every submission.
    assert!(matches!(
        again[44].value(),
        SystemdTransientUnitValue::ExtraFileDescriptors(descriptors) if descriptors.len() == 1
    ));
    Ok(())
}

/// The stdio readback (ADR-069 R10 §4.3): all three enums `null` and all
/// three descriptor names empty; anything else is refused.
#[test]
fn the_verifier_rejects_any_other_stdio_readback() -> Result<(), Box<dyn Error>> {
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::AirGapped)?;
    let exact = exact_readback(&request, &authority.expected_effective_names);
    assert_eq!(request.verify_readback(&exact), Ok(()));
    for (index, name) in [
        (33, "StandardInput"),
        (34, "StandardOutput"),
        (35, "StandardError"),
    ] {
        for routed in ["journal", "fd", "inherit", "tty"] {
            let mut readback = exact.clone();
            readback[index] = SystemdTransientUnitReadback::new(
                name,
                SystemdTransientUnitReadbackValue::Static(
                    crate::SystemdHardeningReadbackValue::String(routed.to_owned()),
                ),
            );
            assert_eq!(
                request.verify_readback(&readback),
                Err(TransientUnitRequestError::ReadbackMismatch),
                "{name}={routed}"
            );
        }
    }
    for index in 49..52 {
        let name = exact[index].name().to_owned();
        let mut named = exact.clone();
        named[index] = SystemdTransientUnitReadback::new(
            name.clone(),
            SystemdTransientUnitReadbackValue::String("stdin".to_owned()),
        );
        let mut mistyped = exact.clone();
        mistyped[index] =
            SystemdTransientUnitReadback::new(name, SystemdTransientUnitReadbackValue::U32(0));
        for readback in [named, mistyped] {
            assert_eq!(
                request.verify_readback(&readback),
                Err(TransientUnitRequestError::ReadbackMismatch)
            );
        }
    }
    Ok(())
}

/// No TTY property and no `Exec*` property other than `ExecStart` and `ExecStopPost` is ever
/// requested: each would reach the stdio channels (ADR-069 R10 §4.2, I13).
#[test]
fn no_tty_and_no_other_command_property_is_requested() -> Result<(), Box<dyn Error>> {
    for mode in [
        LaunchMode::Local {
            host_service: descriptor()?,
        },
        LaunchMode::AirGapped,
    ] {
        let request = request(mode)?;
        let names = request
            .requested_properties()
            .iter()
            .map(SystemdTransientUnitProperty::name)
            .collect::<Vec<_>>();
        assert!(!names.iter().any(|name| name.starts_with("TTY")));
        assert_eq!(
            names
                .iter()
                .filter(|name| name.starts_with("Exec"))
                .collect::<Vec<_>>(),
            [&"ExecStart", &"ExecStopPost"]
        );
    }
    Ok(())
}

/// The six R10 stdio rows of a verified start's RQE1 (ADR-069 R10 §4.3 and
/// §4.4): three `null` enums, and three descriptors recorded as code 10
/// whose names read back empty.
#[test]
fn a_verified_start_records_the_stdio_rows() -> Result<(), Box<dyn Error>> {
    use pos_reference::sandbox_provider_protocol::DbusValue;
    let authority = SandboxSyscallSetV1::from_canonical_cbor(X86_64)?;
    let request = request(LaunchMode::AirGapped)?;
    let readback = exact_readback(&request, &authority.expected_effective_names);
    request.verify_readback(&readback)?;
    let evidence = crate::verified_requested_configuration(
        [0x41; 16],
        [0x53; 32],
        &request.requested_configuration(),
        &readback,
        &SystemdManagerReadback::new(
            SystemdManagerReadbackOnlyProperty::RootImagePolicy,
            "root=verity+signed+absent",
        ),
    )?;
    let fields = evidence.fields();
    let requested = fields.requested.as_ref().ok_or("requested")?;
    let recorded = fields.readback.as_ref().ok_or("readback")?;
    let value = |list: &[pos_reference::sandbox_provider_protocol::DbusProperty], name: &str| {
        list.iter()
            .find(|property| property.name == name)
            .map(|property| property.value.clone())
    };
    for stream in ["StandardInput", "StandardOutput", "StandardError"] {
        let null = Some(DbusValue::String("null".to_owned()));
        assert_eq!(value(requested, stream), null);
        assert_eq!(value(recorded, stream), null);
        let descriptor = format!("{stream}FileDescriptor");
        assert_eq!(value(requested, &descriptor), Some(DbusValue::Descriptor));
        assert_eq!(
            value(recorded, &descriptor),
            Some(DbusValue::String(String::new()))
        );
    }
    Ok(())
}

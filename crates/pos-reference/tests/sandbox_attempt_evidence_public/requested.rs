//! RQE1: the R9 §7.1 and §7.2 vectors, the R10 §8.2 vector, and R9 §6
//! rules 1 to 3 as R10 §7 extends them.

use ciborium::value::Value;
use pos_reference::sandbox_provider_protocol::{
    DbusProperty, DbusValue, RequestedConfigurationEvidence, RequestedConfigurationEvidenceFields,
    RequestedConfigurationStatus, SandboxProviderProtocolError as ProtocolError,
};

use super::oracle::{
    bounds_raw_size, checks_envelope, encode, filled, integer, rejects_every_retyped_node,
    rejects_malformed_encodings, seal, text, unhex, with, TestResult,
};
use super::vectors::{RQE1_A, RQE1_B, RQE1_B_DIGEST, RQE1_C, RQE1_HELD_A};

fn decode(bytes: &[u8]) -> Result<(), ProtocolError> {
    RequestedConfigurationEvidence::from_canonical_cbor(bytes).map(|_| ())
}

fn property(name: &str, value: DbusValue) -> DbusProperty {
    DbusProperty {
        name: name.to_owned(),
        value,
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// The R9 §7.1 fields, written out from the R9 text.
pub(super) fn vector_a_fields() -> RequestedConfigurationEvidenceFields {
    let requested = vec![
        property("TasksMax", DbusValue::U64(64)),
        property("NoNewPrivileges", DbusValue::Bool(true)),
        property(
            "RestrictAddressFamilies",
            DbusValue::FlaggedStrings(true, strings(&["AF_UNIX"])),
        ),
    ];
    let mut readback = requested.clone();
    readback.insert(
        2,
        property(
            "RootImagePolicy",
            DbusValue::String("root=verity+signed+absent".to_owned()),
        ),
    );
    RequestedConfigurationEvidenceFields {
        attempt_id: [0x11; 16],
        agr1_digest: [0x22; 32],
        status: RequestedConfigurationStatus::Verified,
        requested: Some(requested),
        readback: Some(readback),
    }
}

fn dbus(code: u64, payload: Value) -> Value {
    Value::Array(vec![integer(code), payload])
}

fn payload_for_dbus_code(code: u64) -> Value {
    match code {
        0 => Value::Bool(true),
        1 => text("value"),
        2 | 3 | 11 => integer(1),
        4 => Value::Array(Vec::new()),
        _ => Value::Null,
    }
}

const REQUIRED_PROPERTIES: [(&str, u8); 54] = [
    ("Type", 1),
    ("DynamicUser", 0),
    ("NoNewPrivileges", 0),
    ("PrivateDevices", 0),
    ("PrivateIPC", 0),
    ("PrivateMounts", 0),
    ("PrivateNetwork", 0),
    ("PrivatePIDs", 1),
    ("PrivateUsersEx", 1),
    ("CapabilityBoundingSet", 2),
    ("AmbientCapabilities", 2),
    ("ProtectSystem", 1),
    ("ProtectHome", 1),
    ("ProtectControlGroupsEx", 1),
    ("ProtectKernelTunables", 0),
    ("ProtectKernelModules", 0),
    ("ProtectKernelLogs", 0),
    ("ProtectClock", 0),
    ("ProtectHostname", 0),
    ("ProtectProc", 1),
    ("ProcSubset", 1),
    ("RestrictNamespaces", 2),
    ("RestrictSUIDSGID", 0),
    ("RestrictRealtime", 0),
    ("LockPersonality", 0),
    ("SystemCallArchitectures", 4),
    ("SystemCallErrorNumber", 11),
    ("UMask", 3),
    ("KillMode", 1),
    ("KillSignal", 11),
    ("SendSIGKILL", 0),
    ("StandardInput", 1),
    ("StandardOutput", 1),
    ("StandardError", 1),
    ("RootDirectory", 1),
    ("BindReadOnlyPaths", 6),
    ("SystemCallFilter", 5),
    ("RestrictAddressFamilies", 5),
    ("MemoryMax", 2),
    ("MemorySwapMax", 2),
    ("TasksMax", 2),
    ("CPUQuotaPerSecUSec", 2),
    ("RuntimeMaxUSec", 2),
    ("LimitNOFILE", 2),
    ("LimitFSIZE", 2),
    ("FileDescriptorStoreMax", 3),
    ("ExtraFileDescriptors", 9),
    ("TemporaryFileSystem", 7),
    ("ExecStart", 8),
    ("ExecStopPost", 8),
    ("TimeoutStopUSec", 2),
    ("StandardInputFileDescriptor", 10),
    ("StandardOutputFileDescriptor", 10),
    ("StandardErrorFileDescriptor", 10),
];

fn default_property(name: &str, code: u8) -> DbusProperty {
    let value = match code {
        0 => DbusValue::Bool(true),
        1 if name == "Type" => DbusValue::String("exec".to_owned()),
        1 if ["StandardInput", "StandardOutput", "StandardError"].contains(&name) => {
            DbusValue::String("null".to_owned())
        }
        1 if name == "RootDirectory" => DbusValue::String("/run/root".to_owned()),
        1 => DbusValue::String("value".to_owned()),
        2 if name == "MemoryMax" => DbusValue::U64(1024),
        2 if name == "TasksMax" => DbusValue::U64(64),
        2 => DbusValue::U64(1),
        3 if name == "UMask" => DbusValue::U32(63),
        3 => DbusValue::U32(1),
        4 => DbusValue::StringArray(strings(&["native"])),
        5 if name == "RestrictAddressFamilies" => {
            DbusValue::FlaggedStrings(true, strings(&["AF_UNIX"]))
        }
        5 => DbusValue::FlaggedStrings(true, strings(&["read"])),
        6 => DbusValue::BindPaths(vec![(
            "/launcher".to_owned(),
            "/run/launcher".to_owned(),
            false,
            1,
        )]),
        7 => DbusValue::StringPairs(vec![("/work".to_owned(), "size=4096".to_owned())]),
        8 if name == "ExecStart" => DbusValue::Commands(vec![(
            "/run/launcher".to_owned(),
            strings(&["/run/launcher", "00ff"]),
            false,
        )]),
        8 => DbusValue::Commands(Vec::new()),
        9 => DbusValue::DescriptorNames(strings(&["release"])),
        10 => DbusValue::Descriptor,
        11 if name == "KillSignal" => DbusValue::I32(9),
        11 => DbusValue::I32(1),
        _ => DbusValue::Bool(false),
    };
    property(name, value)
}

fn required_properties() -> Vec<DbusProperty> {
    let mut properties = REQUIRED_PROPERTIES
        .iter()
        .map(|(name, code)| default_property(name, *code))
        .collect::<Vec<_>>();
    let launcher = "/.pigloros/release-launcher";
    for property in &mut properties {
        property.value = match property.name.as_str() {
            "SystemCallErrorNumber" => DbusValue::I32(1),
            "KillSignal" => DbusValue::I32(9),
            "ExecStopPost" => DbusValue::Commands(vec![(
                launcher.to_owned(),
                strings(&[launcher, "terminal-hold"]),
                true,
            )]),
            "TimeoutStopUSec" => DbusValue::U64(60_000_000),
            _ => property.value.clone(),
        };
    }
    sort_properties(&mut properties);
    properties
}

fn readback_properties(requested: &[DbusProperty]) -> Vec<DbusProperty> {
    let mut readback = requested
        .iter()
        .map(|requested_property| {
            let value = match requested_property.name.as_str() {
                "ExtraFileDescriptors" => match &requested_property.value {
                    DbusValue::DescriptorNames(names) => DbusValue::StringArray(names.clone()),
                    _ => DbusValue::StringArray(Vec::new()),
                },
                "StandardInputFileDescriptor"
                | "StandardOutputFileDescriptor"
                | "StandardErrorFileDescriptor" => DbusValue::String(String::new()),
                _ => requested_property.value.clone(),
            };
            property(&requested_property.name, value)
        })
        .collect::<Vec<_>>();
    readback.push(property(
        "RootImagePolicy",
        DbusValue::String("root=verity".to_owned()),
    ));
    sort_properties(&mut readback);
    readback
}

fn sort_properties(properties: &mut [DbusProperty]) {
    properties
        .sort_by(|left, right| (left.name.len(), &left.name).cmp(&(right.name.len(), &right.name)));
}

fn value_payload(value: &DbusValue) -> Value {
    match value {
        DbusValue::Bool(value) => Value::Bool(*value),
        DbusValue::String(value) => text(value),
        DbusValue::U64(value) => integer(*value),
        DbusValue::U32(value) => integer(u64::from(*value)),
        DbusValue::StringArray(values) | DbusValue::DescriptorNames(values) => {
            Value::Array(values.iter().map(|value| text(value)).collect())
        }
        DbusValue::FlaggedStrings(flag, values) => Value::Array(vec![
            Value::Bool(*flag),
            Value::Array(values.iter().map(|value| text(value)).collect()),
        ]),
        DbusValue::BindPaths(paths) => Value::Array(
            paths
                .iter()
                .map(|(source, destination, ignore, flags)| {
                    Value::Array(vec![
                        text(source),
                        text(destination),
                        Value::Bool(*ignore),
                        integer(*flags),
                    ])
                })
                .collect(),
        ),
        DbusValue::StringPairs(pairs) => Value::Array(
            pairs
                .iter()
                .map(|(first, second)| Value::Array(vec![text(first), text(second)]))
                .collect(),
        ),
        DbusValue::Commands(commands) => Value::Array(
            commands
                .iter()
                .map(|(path, arguments, ignore)| {
                    Value::Array(vec![
                        text(path),
                        Value::Array(arguments.iter().map(|argument| text(argument)).collect()),
                        Value::Bool(*ignore),
                    ])
                })
                .collect(),
        ),
        DbusValue::Descriptor => Value::Null,
        DbusValue::I32(value) => Value::Integer(i64::from(*value).into()),
    }
}

fn property_entry(property: &DbusProperty) -> Value {
    entry(
        &property.name,
        dbus(
            u64::from(property.value.code()),
            value_payload(&property.value),
        ),
    )
}

fn entry(name: &str, value: Value) -> Value {
    Value::Array(vec![text(name), value])
}

/// Sort properties by the canonical encoding of their names.
fn sorted(entries: Vec<Value>) -> TestResult<Vec<Value>> {
    let mut keyed = Vec::new();
    for entry in entries {
        let key = match &entry {
            Value::Array(parts) => encode(&parts[0])?,
            _ => return Err("property is not an array".into()),
        };
        keyed.push((key, entry));
    }
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(keyed.into_iter().map(|(_, entry)| entry).collect())
}

fn with_hold_entries(extra: Vec<Value>) -> TestResult<Vec<Value>> {
    let mut entries = required_properties()
        .iter()
        .map(property_entry)
        .collect::<Vec<_>>();
    for item in extra {
        if let Value::Array(parts) = &item {
            entries.retain(|existing| match existing {
                Value::Array(existing_parts) => existing_parts[0] != parts[0],
                _ => true,
            });
        }
        entries.push(item);
    }
    sorted(entries)
}

fn requested_with_hold(extra: Vec<Value>) -> TestResult<Vec<u8>> {
    requested_only(with_hold_entries(extra)?)
}

fn every_code() -> TestResult<(Vec<Value>, Vec<Value>)> {
    let requested = required_properties();
    let readback = readback_properties(&requested);
    Ok((
        sorted(requested.iter().map(property_entry).collect())?,
        sorted(readback.iter().map(property_entry).collect())?,
    ))
}

fn record(
    status: u64,
    requested: Option<Vec<Value>>,
    readback: Option<Vec<Value>>,
) -> TestResult<Vec<u8>> {
    seal(
        "RQE1",
        vec![
            text("RQE1"),
            integer(1),
            filled(0x11, 16),
            filled(0x22, 32),
            integer(status),
            requested.map_or(Value::Null, Value::Array),
            readback.map_or(Value::Null, Value::Array),
        ],
    )
}

fn every_code_record() -> TestResult<Vec<u8>> {
    let (requested, readback) = every_code()?;
    record(0, Some(requested), Some(readback))
}

/// Only the requested list, with no readback (status 3), so a list rule
/// is tested alone.
fn requested_only(requested: Vec<Value>) -> TestResult<Vec<u8>> {
    record(3, Some(requested), None)
}

#[test]
fn rqe1_vectors_decode_and_encode_byte_for_byte() -> TestResult {
    // Historical RQE1-A without terminal-hold properties is rejected under R17.
    assert_eq!(
        decode(&unhex(RQE1_A)?),
        Err(ProtocolError::InconsistentFields)
    );
    assert_eq!(
        decode(&unhex(RQE1_HELD_A)?),
        Err(ProtocolError::InconsistentFields),
        "the earlier sparse terminal-hold fixture lacks the full profile"
    );
    let held_a = with_terminal_hold(&vector_a_fields(), "exec");
    let encoded = RequestedConfigurationEvidence::new(&held_a)?;
    let decoded = RequestedConfigurationEvidence::from_canonical_cbor(encoded.canonical_bytes())?;
    assert_eq!(decoded.fields(), &held_a);
    assert_eq!(
        RequestedConfigurationEvidence::new(&held_a)?.canonical_bytes(),
        encoded.canonical_bytes()
    );

    let bytes = unhex(RQE1_B)?;
    let fields = RequestedConfigurationEvidenceFields {
        status: RequestedConfigurationStatus::NotRequested,
        requested: None,
        readback: None,
        ..vector_a_fields()
    };
    let decoded = RequestedConfigurationEvidence::from_canonical_cbor(&bytes)?;
    assert_eq!(decoded.fields(), &fields);
    assert_eq!(decoded.digest().to_vec(), unhex(RQE1_B_DIGEST)?);
    assert_eq!(
        RequestedConfigurationEvidence::new(&fields)?.canonical_bytes(),
        bytes.as_slice()
    );
    Ok(())
}

#[test]
fn rqe1_every_value_code_round_trips() -> TestResult {
    let bytes = every_code_record()?;
    let decoded = RequestedConfigurationEvidence::from_canonical_cbor(&bytes)?;
    let requested = decoded.fields().requested.clone().ok_or("requested list")?;
    let mut codes = requested
        .iter()
        .map(|property| property.value.code())
        .collect::<Vec<_>>();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes, (0..=11).collect::<Vec<_>>());
    let values = requested
        .into_iter()
        .map(|property| property.value)
        .collect::<Vec<_>>();
    for expected in [
        DbusValue::String("exec".to_owned()),
        DbusValue::U32(63),
        DbusValue::Bool(true),
        DbusValue::U64(1024),
        DbusValue::StringArray(strings(&["native"])),
        DbusValue::FlaggedStrings(true, strings(&["read"])),
        DbusValue::BindPaths(vec![(
            "/launcher".to_owned(),
            "/run/launcher".to_owned(),
            false,
            1,
        )]),
        DbusValue::StringPairs(vec![("/work".to_owned(), "size=4096".to_owned())]),
        DbusValue::Commands(vec![(
            "/run/launcher".to_owned(),
            strings(&["/run/launcher", "00ff"]),
            false,
        )]),
        DbusValue::DescriptorNames(strings(&["release"])),
        DbusValue::Descriptor,
        DbusValue::I32(1),
    ] {
        assert!(values.contains(&expected), "{expected:?} did not decode");
    }
    assert_eq!(
        RequestedConfigurationEvidence::new(decoded.fields())?.canonical_bytes(),
        bytes.as_slice()
    );
    Ok(())
}

#[test]
fn rqe1_rule_1_envelope_size_and_types() -> TestResult {
    let held_a =
        RequestedConfigurationEvidence::new(&with_terminal_hold(&vector_a_fields(), "exec"))?;
    let held_bytes = held_a.canonical_bytes();
    checks_envelope(held_bytes, decode)?;
    rejects_malformed_encodings(held_bytes, decode);
    bounds_raw_size(1024 * 1024, decode);
    rejects_every_retyped_node(held_bytes, decode)?;
    rejects_every_retyped_node(&every_code_record()?, decode)?;
    rejects_every_retyped_node(&unhex(RQE1_B)?, decode)
}

#[test]
fn rqe1_rule_2_zero_identities_and_status_nullability() -> TestResult {
    let held_a = with_terminal_hold(&vector_a_fields(), "exec");
    let vector = RequestedConfigurationEvidence::new(&held_a)?
        .canonical_bytes()
        .to_vec();
    for (index, length) in [(2, 16), (3, 32)] {
        assert_eq!(
            decode(&with(&vector, &[index], filled(0, length))?),
            Err(ProtocolError::FieldOutOfBounds)
        );
    }
    assert_eq!(
        decode(&with(&vector, &[4], integer(4))?),
        Err(ProtocolError::FieldOutOfBounds)
    );
    let requested = held_a.requested.ok_or("requested")?;
    let readback = held_a.readback.ok_or("readback")?;
    for status in 0_u8..=3 {
        for (has_requested, has_readback) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let shaped = RequestedConfigurationEvidenceFields {
                attempt_id: [0x11; 16],
                agr1_digest: [0x22; 32],
                status: RequestedConfigurationStatus::try_from(status)?,
                requested: has_requested.then(|| requested.clone()),
                readback: has_readback.then(|| readback.clone()),
            };
            let legal = matches!(
                (status, has_requested, has_readback),
                (0 | 2, true, true) | (1, false, false) | (3, true, false)
            );
            let result = RequestedConfigurationEvidence::new(&shaped).map(|_| ());
            if legal {
                assert_eq!(result, Ok(()), "status {status} rejected");
            } else {
                assert_eq!(
                    result,
                    Err(ProtocolError::InconsistentFields),
                    "status {status} accepted {has_requested} {has_readback}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn rqe1_property_lists_are_bounded() -> TestResult {
    let named = |count: usize| {
        (0..count)
            .map(|index| entry(&format!("P{index:03}"), dbus(2, integer(1))))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        decode(&requested_only(named(128))?),
        Err(ProtocolError::InconsistentFields),
        "128 well-formed unlisted entries pass list-bound parsing and fail table validation"
    );
    assert_eq!(
        decode(&requested_only(named(129))?),
        Err(ProtocolError::FieldOutOfBounds)
    );
    assert_eq!(
        decode(&requested_only(Vec::new())?),
        Err(ProtocolError::FieldOutOfBounds)
    );
    Ok(())
}

#[test]
fn rqe1_property_names_follow_the_cddl_rule() -> TestResult {
    use ProtocolError::{FieldOutOfBounds, InconsistentFields};

    let longest = format!("A{}", "b".repeat(63));
    let too_long = format!("{longest}c");
    for (name, expected) in [
        ("TasksMax", Ok(())),
        ("A", Err(InconsistentFields)),
        ("Z9", Err(InconsistentFields)),
        (longest.as_str(), Err(InconsistentFields)),
        (too_long.as_str(), Err(FieldOutOfBounds)),
        ("", Err(FieldOutOfBounds)),
        ("aB", Err(FieldOutOfBounds)),
        ("9B", Err(FieldOutOfBounds)),
        ("Tasks_Max", Err(FieldOutOfBounds)),
        ("Tasks Max", Err(FieldOutOfBounds)),
        ("TasksMäx", Err(FieldOutOfBounds)),
    ] {
        let bytes = if expected == Err(FieldOutOfBounds) {
            requested_only(vec![entry(name, dbus(2, integer(1)))])?
        } else {
            requested_with_hold(vec![entry(name, dbus(2, integer(1)))])?
        };
        let result = decode(&bytes);
        assert_eq!(result, expected, "name {name:?}");
    }
    Ok(())
}

#[test]
fn rqe1_rule_3_properties_are_strictly_sorted_length_first() -> TestResult {
    let short = entry("UMask", dbus(3, integer(63)));
    let long = entry("MemoryMax", dbus(2, integer(1)));
    assert_eq!(
        decode(&requested_with_hold(vec![short.clone(), long.clone()])?),
        Ok(())
    );
    assert_eq!(
        decode(&requested_only(vec![long, short.clone()])?),
        Err(ProtocolError::NonCanonicalOrder)
    );
    assert_eq!(
        decode(&requested_only(vec![short.clone(), short])?),
        Err(ProtocolError::NonCanonicalOrder)
    );
    Ok(())
}

#[test]
fn rqe1_value_codes_and_payloads_are_bounded() -> TestResult {
    let longest = "x".repeat(262_144);
    let texts = |count: usize| Value::Array((0..count).map(|_| text("a")).collect());
    let bind = Value::Array(vec![text("/a"), text("/b"), Value::Bool(true), integer(0)]);
    let pair = Value::Array(vec![text("/work"), text("size=1")]);
    let command =
        |arguments: usize| Value::Array(vec![text("/l"), texts(arguments), Value::Bool(false)]);
    let repeated = |value: &Value, count: usize| Value::Array(vec![value.clone(); count]);
    for (name, value, expected) in [
        (
            "MemoryMax",
            dbus(12, integer(0)),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        ("RootDirectory", dbus(1, text(&longest)), Ok(())),
        (
            "RootDirectory",
            dbus(1, text(&format!("{longest}y"))),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        ("UMask", dbus(3, integer(u64::from(u32::MAX))), Ok(())),
        (
            "UMask",
            dbus(3, integer(u64::from(u32::MAX) + 1)),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        ("MemoryMax", dbus(2, integer(u64::MAX)), Ok(())),
        ("SystemCallArchitectures", dbus(4, texts(512)), Ok(())),
        (
            "SystemCallErrorNumber",
            dbus(11, Value::Integer((-1_i64).into())),
            Err(ProtocolError::InconsistentFields),
        ),
        (
            "SystemCallErrorNumber",
            dbus(11, integer(u64::from(u32::MAX))),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        (
            "SystemCallFilter",
            dbus(5, Value::Array(vec![Value::Bool(false), texts(512)])),
            Ok(()),
        ),
        ("BindReadOnlyPaths", dbus(6, repeated(&bind, 64)), Ok(())),
        (
            "BindReadOnlyPaths",
            dbus(6, repeated(&bind, 65)),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        ("TemporaryFileSystem", dbus(7, repeated(&pair, 64)), Ok(())),
        (
            "TemporaryFileSystem",
            dbus(7, repeated(&pair, 65)),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        ("ExecStart", dbus(8, repeated(&command(256), 8)), Ok(())),
        (
            "ExecStart",
            dbus(8, repeated(&command(0), 9)),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        (
            "ExecStart",
            dbus(8, Value::Array(vec![command(257)])),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        ("ExtraFileDescriptors", dbus(9, texts(8)), Ok(())),
        (
            "ExtraFileDescriptors",
            dbus(9, texts(9)),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        (
            "ExtraFileDescriptors",
            dbus(9, Value::Array(vec![text(&"n".repeat(255))])),
            Ok(()),
        ),
        (
            "ExtraFileDescriptors",
            dbus(9, Value::Array(vec![text(&"n".repeat(256))])),
            Err(ProtocolError::FieldOutOfBounds),
        ),
        (
            "ExtraFileDescriptors",
            dbus(9, Value::Array(vec![text("")])),
            Err(ProtocolError::FieldOutOfBounds),
        ),
    ] {
        assert_eq!(
            decode(&requested_with_hold(vec![entry(name, value)])?),
            expected
        );
    }
    Ok(())
}

#[test]
fn rqe1_signed_value_must_be_an_integer() -> TestResult {
    assert_eq!(
        decode(&requested_only(vec![entry(
            "SystemCallErrorNumber",
            dbus(11, text("1"))
        )])?),
        Err(ProtocolError::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn rqe1_records_above_one_mebibyte_are_rejected() -> TestResult {
    let longest = text(&"x".repeat(262_144));
    let properties = (0..4)
        .map(|index| entry(&format!("P{index}"), dbus(1, longest.clone())))
        .collect();
    assert_eq!(
        decode(&requested_only(properties)?),
        Err(ProtocolError::FieldOutOfBounds)
    );
    Ok(())
}

/// Replace one readback entry's value, keeping the list sorted.
fn readback_with(status: u64, name: &str, value: &Value) -> TestResult<Vec<u8>> {
    let (requested, mut readback) = every_code()?;
    for property in &mut readback {
        if let Value::Array(parts) = property {
            if parts[0] == text(name) {
                parts[1] = value.clone();
            }
        }
    }
    record(status, Some(requested), Some(readback))
}

#[test]
fn rqe1_rule_3_readback_codes_follow_the_table() -> TestResult {
    for status in [0, 2] {
        for (name, value) in [
            ("RootImagePolicy", dbus(4, Value::Array(Vec::new()))),
            (
                "ExtraFileDescriptors",
                dbus(9, Value::Array(vec![text("release")])),
            ),
            ("MemoryMax", dbus(3, integer(1024))),
            ("Type", dbus(2, integer(1))),
            // R10: code 10 is never read back.
            ("StandardInputFileDescriptor", dbus(10, Value::Null)),
            (
                "StandardInputFileDescriptor",
                dbus(4, Value::Array(Vec::new())),
            ),
        ] {
            assert_eq!(
                decode(&readback_with(status, name, &value)?),
                Err(ProtocolError::InconsistentFields),
                "status {status} accepted {name}"
            );
        }
        let changed_memory_max = decode(&readback_with(status, "MemoryMax", &dbus(2, integer(7)))?);
        assert_eq!(
            changed_memory_max,
            if status == 0 {
                Err(ProtocolError::InconsistentFields)
            } else {
                Ok(())
            }
        );
    }
    Ok(())
}

#[test]
fn rqe1_rule_3_verified_readback_names_requested_and_root_image_policy() -> TestResult {
    let (requested, readback) = every_code()?;
    let without = |name: &str| {
        readback
            .iter()
            .filter(|entry| match entry {
                Value::Array(parts) => parts[0] != text(name),
                _ => true,
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    let unknown = sorted(
        readback
            .iter()
            .cloned()
            .chain([entry("Unrequested", dbus(1, text("x")))])
            .collect(),
    )?;
    for (status, listed, accepted) in [
        (0, without("RootImagePolicy"), false),
        (0, without("UMask"), false),
        (2, without("RootImagePolicy"), true),
        (2, without("UMask"), true),
        (0, unknown.clone(), false),
        (2, unknown, false),
    ] {
        let expected = if accepted {
            Ok(())
        } else {
            Err(ProtocolError::InconsistentFields)
        };
        assert_eq!(
            decode(&record(status, Some(requested.clone()), Some(listed))?),
            expected
        );
    }
    Ok(())
}

#[test]
fn rqe1_encoder_applies_the_decoder_rules() -> TestResult {
    let mut fields = with_terminal_hold(&vector_a_fields(), "exec");
    fields.requested = Some(vec![property("tasks", DbusValue::U64(1))]);
    assert_eq!(
        RequestedConfigurationEvidence::new(&fields),
        Err(ProtocolError::FieldOutOfBounds)
    );
    let mut unsorted = with_terminal_hold(&vector_a_fields(), "exec");
    if let Some(requested) = unsorted.requested.as_mut() {
        requested.reverse();
    }
    assert_eq!(
        RequestedConfigurationEvidence::new(&unsorted),
        Err(ProtocolError::NonCanonicalOrder)
    );
    let mut descriptors = with_terminal_hold(
        &RequestedConfigurationEvidenceFields {
            status: RequestedConfigurationStatus::ReadbackUnavailable,
            requested: Some(vec![property(
                "ExtraFileDescriptors",
                DbusValue::DescriptorNames(strings(&["release"])),
            )]),
            readback: None,
            ..vector_a_fields()
        },
        "exec",
    );
    descriptors.readback = None;
    let decoded = RequestedConfigurationEvidence::new(&descriptors)?;
    assert_eq!(decoded.fields(), &descriptors);
    Ok(())
}

#[test]
fn rqe1_rule_3_requested_codes_follow_the_table() -> TestResult {
    let flagged = || Value::Array(vec![Value::Bool(true), Value::Array(Vec::new())]);
    let empty = || Value::Array(Vec::new());
    for (name, code, payload) in [
        ("RootDirectory", 1, text("/run/root")),
        ("SystemCallFilter", 5, flagged()),
        ("RestrictAddressFamilies", 5, flagged()),
        ("BindReadOnlyPaths", 6, empty()),
        ("MemoryMax", 2, integer(1)),
        ("MemorySwapMax", 2, integer(1)),
        ("TasksMax", 2, integer(1)),
        ("CPUQuotaPerSecUSec", 2, integer(1)),
        ("RuntimeMaxUSec", 2, integer(1)),
        ("LimitNOFILE", 2, integer(1)),
        ("LimitFSIZE", 2, integer(1)),
        ("FileDescriptorStoreMax", 3, integer(1)),
        ("TemporaryFileSystem", 7, empty()),
        ("ExecStart", 8, empty()),
        ("ExtraFileDescriptors", 9, empty()),
        ("StandardInput", 1, text("null")),
        ("StandardOutput", 1, text("null")),
        ("StandardError", 1, text("null")),
        ("StandardInputFileDescriptor", 10, Value::Null),
        ("StandardOutputFileDescriptor", 10, Value::Null),
        ("StandardErrorFileDescriptor", 10, Value::Null),
    ] {
        assert_eq!(
            decode(&requested_with_hold(vec![entry(
                name,
                dbus(code, payload)
            )])?),
            Ok(()),
            "{name}"
        );
        // Every fixed name rejects a value of another code.
        let wrong = if code == 2 {
            dbus(3, integer(1))
        } else {
            dbus(2, integer(1))
        };
        assert_eq!(
            decode(&requested_with_hold(vec![entry(name, wrong)])?),
            Err(ProtocolError::InconsistentFields),
            "{name}"
        );
    }
    assert_eq!(
        decode(&requested_with_hold(vec![entry(
            "RootImagePolicy",
            dbus(1, text("x"))
        )])?),
        Err(ProtocolError::InconsistentFields)
    );
    assert_eq!(
        decode(&requested_with_hold(vec![entry(
            "ExecStopPost",
            dbus(8, Value::Array(Vec::new()))
        )])?),
        Err(ProtocolError::InconsistentFields)
    );
    for status in [0, 2] {
        let (mut requested, mut readback) = every_code()?;
        for list in [&mut requested, &mut readback] {
            for property in list.iter_mut() {
                if let Value::Array(parts) = property {
                    if parts[0] == text("MemoryMax") {
                        parts[1] = dbus(3, integer(1024));
                    }
                }
            }
        }
        assert_eq!(
            decode(&record(status, Some(requested), Some(readback))?),
            Err(ProtocolError::InconsistentFields),
            "status {status}"
        );
    }
    Ok(())
}

#[test]
fn rqe1_rejects_names_outside_the_submission_table() -> TestResult {
    let empty = || Value::Array(Vec::new());
    for (name, code, payload) in [
        ("ExecStartPre", 8, empty()),
        ("WorkingDirectory", 1, text("/work")),
    ] {
        assert_eq!(
            decode(&requested_with_hold(vec![entry(
                name,
                dbus(code, payload)
            )])?),
            Err(ProtocolError::InconsistentFields),
            "{name} cannot be decoded or submitted"
        );
    }
    for status in [0, 2] {
        let requested = with_hold_entries(vec![entry("WorkingDirectory", dbus(1, text("/work")))])?;
        let mut readback = requested.clone();
        readback.push(entry("RootImagePolicy", dbus(1, text("root=verity"))));
        let readback = sorted(readback)?;
        assert_eq!(
            decode(&record(status, Some(requested), Some(readback))?),
            Err(ProtocolError::InconsistentFields),
            "status {status} rejects an unlisted requested property"
        );
    }
    Ok(())
}

#[test]
fn rqe1_hardening_and_stdio_properties_enforce_signatures() -> TestResult {
    for (name, code) in [
        ("Type", 1),
        ("DynamicUser", 0),
        ("NoNewPrivileges", 0),
        ("PrivateDevices", 0),
        ("PrivateIPC", 0),
        ("PrivateMounts", 0),
        ("PrivateNetwork", 0),
        ("PrivatePIDs", 1),
        ("PrivateUsersEx", 1),
        ("CapabilityBoundingSet", 2),
        ("AmbientCapabilities", 2),
        ("ProtectSystem", 1),
        ("ProtectHome", 1),
        ("ProtectControlGroupsEx", 1),
        ("ProtectKernelTunables", 0),
        ("ProtectKernelModules", 0),
        ("ProtectKernelLogs", 0),
        ("ProtectClock", 0),
        ("ProtectHostname", 0),
        ("ProtectProc", 1),
        ("ProcSubset", 1),
        ("RestrictNamespaces", 2),
        ("RestrictSUIDSGID", 0),
        ("RestrictRealtime", 0),
        ("LockPersonality", 0),
        ("SystemCallArchitectures", 4),
        ("SystemCallErrorNumber", 11),
        ("UMask", 3),
        ("KillMode", 1),
        ("KillSignal", 11),
        ("SendSIGKILL", 0),
        ("StandardInput", 1),
        ("StandardOutput", 1),
        ("StandardError", 1),
    ] {
        let valid_payload = if name == "KillSignal" {
            integer(9)
        } else {
            payload_for_dbus_code(code)
        };
        let valid = dbus(code, valid_payload);
        let valid_bytes = requested_with_hold(vec![entry(name, valid)])?;
        let decoded = RequestedConfigurationEvidence::from_canonical_cbor(&valid_bytes)?;
        assert_eq!(
            RequestedConfigurationEvidence::new(decoded.fields())?.canonical_bytes(),
            valid_bytes.as_slice(),
            "{name} accepts its specified D-Bus signature"
        );

        let wrong_code = if code == 2 { 1 } else { 2 };
        let invalid = dbus(wrong_code, payload_for_dbus_code(wrong_code));
        for status in [0, 2, 3] {
            let requested = with_hold_entries(vec![entry(name, invalid.clone())])?;
            let readback = (status != 3)
                .then(|| {
                    let mut list = requested.clone();
                    list.push(entry("RootImagePolicy", dbus(1, text("root=verity"))));
                    sorted(list)
                })
                .transpose()?;
            let bytes = record(status, Some(requested), readback)?;
            assert_eq!(
                decode(&bytes),
                Err(ProtocolError::InconsistentFields),
                "status {status} rejects a wrong submission signature for {name}"
            );
        }
    }
    Ok(())
}

pub(super) fn with_terminal_hold(
    fields: &RequestedConfigurationEvidenceFields,
    service_type: &str,
) -> RequestedConfigurationEvidenceFields {
    let mut fields = fields.clone();
    if let Some(existing) = fields.requested.as_ref() {
        let mut requested = required_properties();
        for previous in existing {
            if let Some(property) = requested
                .iter_mut()
                .find(|property| property.name == previous.name)
            {
                *property = previous.clone();
            } else {
                requested.push(previous.clone());
            }
        }
        set_terminal_hold_values(&mut requested, service_type);
        sort_properties(&mut requested);
        fields.requested = Some(requested);
    }
    if let Some(existing) = fields.readback.as_ref() {
        let mut readback = fields.requested.as_deref().map_or_else(
            || readback_properties(&required_properties()),
            readback_properties,
        );
        for previous in existing {
            if let Some(property) = readback
                .iter_mut()
                .find(|property| property.name == previous.name)
            {
                *property = previous.clone();
            } else {
                readback.push(previous.clone());
            }
        }
        set_terminal_hold_values(&mut readback, service_type);
        sort_properties(&mut readback);
        fields.readback = Some(readback);
    }
    fields
}

fn set_terminal_hold_values(properties: &mut [DbusProperty], service_type: &str) {
    let launcher = "/.pigloros/release-launcher";
    for property in properties {
        property.value = match property.name.as_str() {
            "Type" => DbusValue::String(service_type.to_owned()),
            "SystemCallErrorNumber" => DbusValue::I32(1),
            "KillSignal" => DbusValue::I32(9),
            "ExecStopPost" => DbusValue::Commands(vec![(
                launcher.to_owned(),
                strings(&[launcher, "terminal-hold"]),
                true,
            )]),
            "TimeoutStopUSec" => DbusValue::U64(60_000_000),
            _ => property.value.clone(),
        };
    }
}

pub(super) fn shorten_stop_timeout_readback(
    fields: &mut RequestedConfigurationEvidenceFields,
) -> TestResult {
    fields
        .readback
        .as_mut()
        .and_then(|list| {
            list.iter_mut()
                .find(|property| property.name == "TimeoutStopUSec")
        })
        .ok_or("stop timeout readback")?
        .value = DbusValue::U64(1);
    Ok(())
}

#[test]
fn rqe1_terminal_hold_requires_an_exact_request() -> TestResult {
    use RequestedConfigurationStatus as Status;
    let fields = with_terminal_hold(&vector_a_fields(), "exec");
    let accepted = RequestedConfigurationEvidence::new(&fields)?;
    assert_eq!(
        RequestedConfigurationEvidence::from_canonical_cbor(accepted.canonical_bytes())?,
        accepted
    );
    assert_eq!(
        RequestedConfigurationEvidence::new(&vector_a_fields()),
        Err(ProtocolError::InconsistentFields)
    );

    let mut mismatch = fields.clone();
    shorten_stop_timeout_readback(&mut mismatch)?;
    assert_eq!(
        RequestedConfigurationEvidence::new(&mismatch),
        Err(ProtocolError::InconsistentFields)
    );
    mismatch.status = Status::Mismatch;
    let unavailable = RequestedConfigurationEvidenceFields {
        status: Status::ReadbackUnavailable,
        readback: None,
        ..fields.clone()
    };
    for request in [fields, mismatch, unavailable] {
        RequestedConfigurationEvidence::new(&request)?;
        for name in [
            "ExecStopPost",
            "TimeoutStopUSec",
            "SystemCallErrorNumber",
            "KillSignal",
            "MemoryMax",
        ] {
            let mut missing = request.clone();
            missing
                .requested
                .as_mut()
                .ok_or("request")?
                .retain(|property| property.name != name);
            assert_eq!(
                RequestedConfigurationEvidence::new(&missing),
                Err(ProtocolError::InconsistentFields)
            );
        }
        let launcher = "/.pigloros/release-launcher";
        for (name, value) in [
            ("ExecStopPost", DbusValue::Commands(Vec::new())),
            (
                "ExecStopPost",
                DbusValue::Commands(vec![(
                    launcher.to_owned(),
                    strings(&[launcher, "terminal-hold"]),
                    false,
                )]),
            ),
            ("TimeoutStopUSec", DbusValue::U64(59_999_999)),
            ("SystemCallErrorNumber", DbusValue::I32(2)),
            ("SystemCallErrorNumber", DbusValue::U64(1)),
            ("KillSignal", DbusValue::I32(15)),
            ("KillSignal", DbusValue::U64(9)),
        ] {
            let mut changed = request.clone();
            changed
                .requested
                .as_mut()
                .and_then(|list| list.iter_mut().find(|property| property.name == name))
                .ok_or("request property")?
                .value = value;
            assert_eq!(
                RequestedConfigurationEvidence::new(&changed),
                Err(ProtocolError::InconsistentFields)
            );
        }
    }

    for (name, value) in [
        ("SystemCallErrorNumber", DbusValue::I32(2)),
        ("KillSignal", DbusValue::I32(15)),
    ] {
        let mut changed = with_terminal_hold(&vector_a_fields(), "exec");
        changed
            .readback
            .as_mut()
            .and_then(|list| list.iter_mut().find(|property| property.name == name))
            .ok_or("readback property")?
            .value = value;
        assert_eq!(
            RequestedConfigurationEvidence::new(&changed),
            Err(ProtocolError::InconsistentFields)
        );
    }

    let not_requested = RequestedConfigurationEvidence::from_canonical_cbor(&unhex(RQE1_B)?)?;
    assert_eq!(
        RequestedConfigurationEvidence::new(not_requested.fields())?.canonical_bytes(),
        not_requested.canonical_bytes()
    );
    Ok(())
}

const STDIO_ENUMS: [&str; 3] = ["StandardError", "StandardInput", "StandardOutput"];
const STDIO_DESCRIPTORS: [&str; 3] = [
    "StandardErrorFileDescriptor",
    "StandardInputFileDescriptor",
    "StandardOutputFileDescriptor",
];

/// The R10 §8.2 fields, written out from the R10 text.
fn vector_c_fields() -> RequestedConfigurationEvidenceFields {
    let enums = STDIO_ENUMS.map(|name| property(name, DbusValue::String("null".to_owned())));
    let requested = enums
        .iter()
        .cloned()
        .chain(STDIO_DESCRIPTORS.map(|name| property(name, DbusValue::Descriptor)))
        .collect();
    let readback = enums
        .into_iter()
        .chain([property(
            "RootImagePolicy",
            DbusValue::String("root=verity+signed+absent".to_owned()),
        )])
        .chain(STDIO_DESCRIPTORS.map(|name| property(name, DbusValue::String(String::new()))))
        .collect();
    RequestedConfigurationEvidenceFields {
        attempt_id: [0x11; 16],
        agr1_digest: [0x22; 32],
        status: RequestedConfigurationStatus::Verified,
        requested: Some(requested),
        readback: Some(readback),
    }
}

fn vector_c_with(
    status: u64,
    list: usize,
    name: &str,
    value: Option<&Value>,
) -> TestResult<Vec<u8>> {
    let base =
        RequestedConfigurationEvidence::new(&with_terminal_hold(&vector_c_fields(), "exec"))?;
    super::oracle::edit(base.canonical_bytes(), |fields| {
        fields[4] = integer(status);
        let Value::Array(entries) = &mut fields[list] else {
            return Err("property list".into());
        };
        entries.retain_mut(|entry| match entry {
            Value::Array(parts) if parts[0] == text(name) => value.is_some_and(|value| {
                parts[1] = value.clone();
                true
            }),
            _ => true,
        });
        Ok(())
    })
}

#[test]
fn rqe1_c_vector_decodes_and_encodes_byte_for_byte() -> TestResult {
    assert_eq!(
        decode(&unhex(RQE1_C)?),
        Err(ProtocolError::InconsistentFields)
    );
    let held_c = with_terminal_hold(&vector_c_fields(), "exec");
    let encoded = RequestedConfigurationEvidence::new(&held_c)?;
    let decoded = RequestedConfigurationEvidence::from_canonical_cbor(encoded.canonical_bytes())?;
    assert_eq!(decoded.fields(), &held_c);
    rejects_every_retyped_node(encoded.canonical_bytes(), decode)
}

#[test]
fn rqe1_r10_rule_3_code_10_names_only_the_stdio_descriptors() -> TestResult {
    for name in ["StandardInput", "ExtraFileDescriptors", "Unfixed"] {
        assert_eq!(
            decode(&requested_with_hold(vec![entry(
                name,
                dbus(10, Value::Null)
            )])?),
            Err(ProtocolError::InconsistentFields),
            "{name}"
        );
    }
    assert_eq!(
        decode(&requested_with_hold(vec![entry(
            "StandardOutputFileDescriptor",
            dbus(10, integer(1))
        )])?),
        Err(ProtocolError::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn rqe1_r10_rule_3_a_verified_readback_has_the_stdio_values() -> TestResult {
    let null = || Some(dbus(1, text("null")));
    let empty = || Some(dbus(1, text("")));
    for (list, name, value, verified) in [
        // `StandardErrorFileDescriptor` omitted from `requested`.
        (5, "StandardErrorFileDescriptor", None, false),
        (6, "StandardErrorFileDescriptor", None, false),
        (6, "StandardOutput", Some(dbus(1, text("journal"))), false),
        (6, "StandardInput", Some(dbus(1, text("fd"))), false),
        (6, "StandardError", Some(dbus(1, text("inherit"))), false),
        (
            6,
            "StandardInputFileDescriptor",
            Some(dbus(1, text("stdin"))),
            false,
        ),
        (
            6,
            "StandardErrorFileDescriptor",
            Some(dbus(1, text("x"))),
            false,
        ),
        (6, "StandardOutputFileDescriptor", empty(), true),
        (6, "StandardError", null(), true),
    ] {
        assert_eq!(
            decode(&vector_c_with(0, list, name, value.as_ref())?),
            if verified {
                Ok(())
            } else {
                Err(ProtocolError::InconsistentFields)
            },
            "status 0: {name} {value:?}"
        );
        // A mismatch records whatever was read back under the right code.
        if value.is_some() {
            assert_eq!(
                decode(&vector_c_with(2, list, name, value.as_ref())?),
                Ok(())
            );
        }
    }
    Ok(())
}

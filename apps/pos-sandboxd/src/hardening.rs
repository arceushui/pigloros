//! Closed systemd transient-unit hardening requested state.

/// One fixed typed systemd property from the ADR-069 static hardening bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemdHardeningProperty {
    /// `Type: s = exec`.
    TypeExec,
    /// `DynamicUser: b = true`.
    DynamicUser,
    /// `NoNewPrivileges: b = true`.
    NoNewPrivileges,
    /// `PrivateDevices: b = true`.
    PrivateDevices,
    /// `PrivateIPC: b = true`.
    PrivateIpc,
    /// `PrivateMounts: b = true`.
    PrivateMounts,
    /// `PrivateNetwork: b = true`.
    PrivateNetwork,
    /// `PrivatePIDs: s = yes`.
    PrivatePids,
    /// `PrivateUsersEx: s = self`.
    PrivateUsersEx,
    /// `CapabilityBoundingSet: t = 0`.
    CapabilityBoundingSet,
    /// `AmbientCapabilities: t = 0`.
    AmbientCapabilities,
    /// `ProtectSystem: s = strict`.
    ProtectSystem,
    /// `ProtectHome: s = yes`.
    ProtectHome,
    /// `ProtectControlGroupsEx: s = strict`.
    ProtectControlGroupsEx,
    /// `ProtectKernelTunables: b = true`.
    ProtectKernelTunables,
    /// `ProtectKernelModules: b = true`.
    ProtectKernelModules,
    /// `ProtectKernelLogs: b = true`.
    ProtectKernelLogs,
    /// `ProtectClock: b = true`.
    ProtectClock,
    /// `ProtectHostname: b = true`.
    ProtectHostname,
    /// `ProtectProc: s = invisible`.
    ProtectProc,
    /// `ProcSubset: s = pid`.
    ProcSubset,
    /// `RestrictNamespaces: t = 0x7e020080`.
    RestrictNamespaces,
    /// `RestrictSUIDSGID: b = true`.
    RestrictSuidSgid,
    /// `RestrictRealtime: b = true`.
    RestrictRealtime,
    /// `LockPersonality: b = true`.
    LockPersonality,
    /// `SystemCallArchitectures: as = [native]`.
    SystemCallArchitectures,
    /// `SystemCallErrorNumber: i = 1`.
    SystemCallErrorNumber,
    /// `UMask: u = 0077`.
    UMask,
    /// `KillMode: s = control-group`.
    KillMode,
    /// `KillSignal: i = 9`: systemd's stop pass kills every process but the main one the
    /// moment the main process ends, before `ExecStopPost` starts.
    KillSignal,
    /// `SendSIGKILL: b = true`.
    SendSigKill,
    /// `StandardInput: s = null` (ADR-069 R10 §4.2): fd 0 is the provider's
    /// stdin pipe, and no enum routes the stream elsewhere.
    StandardInput,
    /// `StandardOutput: s = null`: fd 1 is the provider's stdout pipe.
    StandardOutput,
    /// `StandardError: s = null`: fd 2 is the provider's checked `/dev/null`.
    StandardError,
}

/// A systemd D-Bus value with one of the exact signatures this bundle permits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemdHardeningValue {
    /// A D-Bus `b` value.
    Bool(bool),
    /// A D-Bus `s` value.
    String(&'static str),
    /// A D-Bus `t` value.
    U64(u64),
    /// A D-Bus `u` value.
    U32(u32),
    /// A D-Bus `i` value.
    I32(i32),
    /// A D-Bus `as` value.
    StringArray(&'static [&'static str]),
}

impl SystemdHardeningValue {
    /// Return the exact D-Bus signature for this value.
    #[must_use]
    pub const fn dbus_signature(self) -> &'static str {
        match self {
            Self::Bool(_) => "b",
            Self::String(_) => "s",
            Self::StringArray(_) => "as",
            Self::U64(_) | Self::U32(_) | Self::I32(_) => self.integer_signature(),
        }
    }

    const fn integer_signature(self) -> &'static str {
        match self {
            Self::U64(_) => "t",
            Self::U32(_) => "u",
            _ => "i",
        }
    }

    fn matches_readback(self, readback: &SystemdHardeningReadbackValue) -> bool {
        match (self, readback) {
            (Self::Bool(expected), SystemdHardeningReadbackValue::Bool(actual)) => {
                expected == *actual
            }
            (Self::String(expected), SystemdHardeningReadbackValue::String(actual)) => {
                expected == actual
            }
            (Self::StringArray(expected), SystemdHardeningReadbackValue::StringArray(actual)) => {
                expected
                    .iter()
                    .copied()
                    .eq(actual.iter().map(String::as_str))
            }
            _ => self.integer_matches(readback),
        }
    }

    const fn integer_matches(self, readback: &SystemdHardeningReadbackValue) -> bool {
        match (self, readback) {
            (Self::U64(expected), SystemdHardeningReadbackValue::U64(actual)) => {
                expected == *actual
            }
            (Self::U32(expected), SystemdHardeningReadbackValue::U32(actual)) => {
                expected == *actual
            }
            (Self::I32(expected), SystemdHardeningReadbackValue::I32(actual)) => {
                expected == *actual
            }
            _ => false,
        }
    }
}

/// An observed systemd D-Bus value with one of the signatures this bundle permits.
///
/// The typed systemd proxy must reject every other D-Bus shape before constructing
/// this value, so untyped D-Bus values cannot reach the verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SystemdHardeningReadbackValue {
    /// A D-Bus `b` value.
    Bool(bool),
    /// A D-Bus `s` value.
    String(String),
    /// A D-Bus `t` value.
    U64(u64),
    /// A D-Bus `u` value.
    U32(u32),
    /// A D-Bus `i` value.
    I32(i32),
    /// A D-Bus `as` value.
    StringArray(Vec<String>),
}

impl From<SystemdHardeningValue> for SystemdHardeningReadbackValue {
    fn from(value: SystemdHardeningValue) -> Self {
        match value {
            SystemdHardeningValue::Bool(value) => Self::Bool(value),
            SystemdHardeningValue::String(value) => Self::String(value.to_owned()),
            SystemdHardeningValue::StringArray(value) => {
                Self::StringArray(value.iter().map(ToString::to_string).collect())
            }
            integer => Self::from_integer(integer),
        }
    }
}

impl SystemdHardeningReadbackValue {
    fn from_integer(value: SystemdHardeningValue) -> Self {
        match value {
            SystemdHardeningValue::U64(value) => Self::U64(value),
            SystemdHardeningValue::U32(value) => Self::U32(value),
            SystemdHardeningValue::I32(value) => Self::I32(value),
            other => Self::from(other),
        }
    }
}

/// One named, typed property returned by a systemd D-Bus readback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdHardeningReadback {
    name: String,
    value: SystemdHardeningReadbackValue,
}

impl SystemdHardeningReadback {
    /// Construct one typed observed property for verification.
    #[must_use]
    pub fn new(name: impl Into<String>, value: SystemdHardeningReadbackValue) -> Self {
        Self {
            name: name.into(),
            value,
        }
    }
}

impl SystemdHardeningProperty {
    /// Return this property's systemd D-Bus name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TypeExec => "Type",
            Self::DynamicUser => "DynamicUser",
            Self::NoNewPrivileges => "NoNewPrivileges",
            Self::PrivateDevices => "PrivateDevices",
            Self::PrivateIpc => "PrivateIPC",
            Self::PrivateMounts => "PrivateMounts",
            Self::PrivateNetwork => "PrivateNetwork",
            Self::PrivatePids => "PrivatePIDs",
            Self::PrivateUsersEx => "PrivateUsersEx",
            Self::CapabilityBoundingSet => "CapabilityBoundingSet",
            Self::AmbientCapabilities => "AmbientCapabilities",
            Self::ProtectSystem => "ProtectSystem",
            Self::ProtectHome => "ProtectHome",
            Self::ProtectControlGroupsEx => "ProtectControlGroupsEx",
            Self::ProtectKernelTunables => "ProtectKernelTunables",
            Self::ProtectKernelModules => "ProtectKernelModules",
            Self::ProtectKernelLogs => "ProtectKernelLogs",
            Self::ProtectClock => "ProtectClock",
            Self::ProtectHostname => "ProtectHostname",
            Self::ProtectProc => "ProtectProc",
            Self::ProcSubset => "ProcSubset",
            Self::RestrictNamespaces => "RestrictNamespaces",
            Self::RestrictSuidSgid => "RestrictSUIDSGID",
            Self::RestrictRealtime => "RestrictRealtime",
            Self::LockPersonality => "LockPersonality",
            Self::SystemCallArchitectures
            | Self::SystemCallErrorNumber
            | Self::UMask
            | Self::KillMode
            | Self::KillSignal
            | Self::SendSigKill
            | Self::StandardInput
            | Self::StandardOutput
            | Self::StandardError => self.tail_name(),
        }
    }

    /// The name of a system-call, `UMask`, kill or standard-stream property.
    const fn tail_name(self) -> &'static str {
        match self {
            Self::SystemCallArchitectures => "SystemCallArchitectures",
            Self::SystemCallErrorNumber => "SystemCallErrorNumber",
            Self::UMask => "UMask",
            Self::KillSignal => "KillSignal",
            _ => self.kill_and_stdio_name(),
        }
    }

    /// The name of a kill or standard-stream property; `StandardError` is
    /// the last of them.
    const fn kill_and_stdio_name(self) -> &'static str {
        match self {
            Self::KillMode => "KillMode",
            Self::SendSigKill => "SendSIGKILL",
            Self::StandardInput => "StandardInput",
            Self::StandardOutput => "StandardOutput",
            _ => "StandardError",
        }
    }

    /// Return this property's fixed typed D-Bus value.
    #[must_use]
    pub const fn value(self) -> SystemdHardeningValue {
        match self {
            Self::TypeExec => SystemdHardeningValue::String("exec"),
            Self::DynamicUser
            | Self::NoNewPrivileges
            | Self::PrivateDevices
            | Self::PrivateIpc
            | Self::PrivateMounts
            | Self::PrivateNetwork
            | Self::ProtectKernelTunables
            | Self::ProtectKernelModules
            | Self::ProtectKernelLogs
            | Self::ProtectClock
            | Self::ProtectHostname
            | Self::RestrictSuidSgid
            | Self::RestrictRealtime
            | Self::LockPersonality => SystemdHardeningValue::Bool(true),
            Self::PrivatePids | Self::ProtectHome => SystemdHardeningValue::String("yes"),
            Self::PrivateUsersEx => SystemdHardeningValue::String("self"),
            Self::CapabilityBoundingSet | Self::AmbientCapabilities => {
                SystemdHardeningValue::U64(0)
            }
            Self::ProtectSystem | Self::ProtectControlGroupsEx => {
                SystemdHardeningValue::String("strict")
            }
            Self::ProtectProc => SystemdHardeningValue::String("invisible"),
            Self::ProcSubset => SystemdHardeningValue::String("pid"),
            Self::RestrictNamespaces => SystemdHardeningValue::U64(0x7e02_0080),
            Self::SystemCallArchitectures
            | Self::SystemCallErrorNumber
            | Self::UMask
            | Self::KillMode
            | Self::KillSignal
            | Self::SendSigKill
            | Self::StandardInput
            | Self::StandardOutput
            | Self::StandardError => self.tail_value(),
        }
    }

    /// The value of a system-call, `UMask`, kill or standard-stream property.
    const fn tail_value(self) -> SystemdHardeningValue {
        match self {
            Self::SystemCallArchitectures => SystemdHardeningValue::StringArray(&["native"]),
            Self::SystemCallErrorNumber => SystemdHardeningValue::I32(1),
            Self::UMask => SystemdHardeningValue::U32(0o077),
            Self::KillSignal => SystemdHardeningValue::I32(9),
            _ => self.kill_and_stdio_value(),
        }
    }

    /// The value of a kill or standard-stream property; the standard
    /// streams, the last of them, are all `null`.
    const fn kill_and_stdio_value(self) -> SystemdHardeningValue {
        match self {
            Self::KillMode => SystemdHardeningValue::String("control-group"),
            Self::SendSigKill => SystemdHardeningValue::Bool(true),
            _ => SystemdHardeningValue::String("null"),
        }
    }
}

/// Closed failures at the static hardening readback seam.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TransientUnitHardeningError {
    /// The typed property sequence differs from the prescribed hardening bundle.
    #[error("systemd transient-unit hardening readback differs from the prescribed bundle")]
    ReadbackMismatch,
}

/// The immutable static portion of the ADR-069 transient-unit property bundle.
pub struct TransientUnitHardening;

impl TransientUnitHardening {
    const REQUESTED_PROPERTIES: [SystemdHardeningProperty; 34] = [
        SystemdHardeningProperty::TypeExec,
        SystemdHardeningProperty::DynamicUser,
        SystemdHardeningProperty::NoNewPrivileges,
        SystemdHardeningProperty::PrivateDevices,
        SystemdHardeningProperty::PrivateIpc,
        SystemdHardeningProperty::PrivateMounts,
        SystemdHardeningProperty::PrivateNetwork,
        SystemdHardeningProperty::PrivatePids,
        SystemdHardeningProperty::PrivateUsersEx,
        SystemdHardeningProperty::CapabilityBoundingSet,
        SystemdHardeningProperty::AmbientCapabilities,
        SystemdHardeningProperty::ProtectSystem,
        SystemdHardeningProperty::ProtectHome,
        SystemdHardeningProperty::ProtectControlGroupsEx,
        SystemdHardeningProperty::ProtectKernelTunables,
        SystemdHardeningProperty::ProtectKernelModules,
        SystemdHardeningProperty::ProtectKernelLogs,
        SystemdHardeningProperty::ProtectClock,
        SystemdHardeningProperty::ProtectHostname,
        SystemdHardeningProperty::ProtectProc,
        SystemdHardeningProperty::ProcSubset,
        SystemdHardeningProperty::RestrictNamespaces,
        SystemdHardeningProperty::RestrictSuidSgid,
        SystemdHardeningProperty::RestrictRealtime,
        SystemdHardeningProperty::LockPersonality,
        SystemdHardeningProperty::SystemCallArchitectures,
        SystemdHardeningProperty::SystemCallErrorNumber,
        SystemdHardeningProperty::UMask,
        SystemdHardeningProperty::KillMode,
        SystemdHardeningProperty::KillSignal,
        SystemdHardeningProperty::SendSigKill,
        SystemdHardeningProperty::StandardInput,
        SystemdHardeningProperty::StandardOutput,
        SystemdHardeningProperty::StandardError,
    ];

    /// Return the complete ordered static requested-state bundle.
    #[must_use]
    pub const fn requested_properties() -> &'static [SystemdHardeningProperty] {
        &Self::REQUESTED_PROPERTIES
    }

    /// Verify complete ordered typed static-property readback.
    ///
    /// Dynamic root, descriptor, address-family, and SCS1-dependent fields are
    /// intentionally absent: they require separate authority-bearing seams.
    ///
    /// # Errors
    /// Rejects a missing, extra, reordered, renamed, mistyped, inverted, or
    /// substituted property before a later execution or release transition can
    /// use this requested state.
    pub fn verify_readback(
        readback: &[SystemdHardeningReadback],
    ) -> Result<(), TransientUnitHardeningError> {
        if readback.len() == Self::requested_properties().len()
            && readback
                .iter()
                .zip(Self::requested_properties())
                .all(|(observed, expected)| {
                    observed.name == expected.name()
                        && expected.value().matches_readback(&observed.value)
                })
        {
            Ok(())
        } else {
            Err(TransientUnitHardeningError::ReadbackMismatch)
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_value_that_is_no_integer_converts_by_the_general_rule() {
        assert_eq!(
            SystemdHardeningReadbackValue::from_integer(SystemdHardeningValue::Bool(true)),
            SystemdHardeningReadbackValue::Bool(true)
        );
    }
}

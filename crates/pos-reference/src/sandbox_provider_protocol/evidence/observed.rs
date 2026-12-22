mod network_readback;

use ciborium::value::Value;

use super::{
    consistent, digest, digest_value, open, optional, optional_value, seal, u32_in, uint_in, Result,
};
use crate::sandbox_provider_protocol::codec::{
    array, bytes_value, id16, text_value, uint, uint_value,
};
pub use network_readback::{
    LocalNetworkReadback, ReadbackFirewallBase, ReadbackFirewallChain, ReadbackFirewallHook,
    ReadbackFirewallPolicy, ReadbackFirewallRule, ReadbackPrefix, ReadbackRoute, ReadbackVethEnd,
};

use crate::sandbox_provider_protocol::{
    CgroupIdentity, FdIdentity, KernelObservationFacts, LauncherReady,
    SandboxProviderProtocolError, WorkMountFacts,
};

const MAGIC: &str = "KOE1";
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_MAJOR: u32 = 4095;
const MAX_MINOR: u32 = 1_048_575;
const MAX_PID: u32 = 4_194_304;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceNumber {
    pub major: u32,
    pub minor: u32,
}

impl DeviceNumber {
    fn value(self) -> Value {
        Value::Array(vec![
            uint_value(u64::from(self.major)),
            uint_value(u64::from(self.minor)),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [major, minor] = array::<2>(value)?;
        Ok(Self {
            major: u32_in(major, 0..=MAX_MAJOR)?,
            minor: u32_in(minor, 0..=MAX_MINOR)?,
        })
    }
}

pub(super) fn cgroup_identity(value: &Value) -> Result<CgroupIdentity> {
    let (device, inode) = device_inode(value)?;
    Ok(CgroupIdentity {
        major: device.major,
        minor: device.minor,
        inode,
    })
}

pub(super) fn cgroup_identity_value(identity: CgroupIdentity) -> Value {
    device_inode_value(
        DeviceNumber {
            major: identity.major,
            minor: identity.minor,
        },
        identity.inode,
    )
}

fn device_inode(value: &Value) -> Result<(DeviceNumber, u64)> {
    let [device, inode] = array::<2>(value)?;
    Ok((DeviceNumber::decode(device)?, uint_in(inode, 1..=u64::MAX)?))
}

fn device_inode_value(device: DeviceNumber, inode: u64) -> Value {
    Value::Array(vec![device.value(), uint_value(inode)])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceIdentity {
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
}

impl NamespaceIdentity {
    fn value(self) -> Value {
        device_inode_value(
            DeviceNumber {
                major: self.major,
                minor: self.minor,
            },
            self.inode,
        )
    }

    fn decode(value: &Value) -> Result<Self> {
        device_inode(value).map(|(device, inode)| Self {
            major: device.major,
            minor: device.minor,
            inode,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockIdentity {
    pub device: DeviceNumber,
    pub diskseq: u64,
}

impl BlockIdentity {
    fn value(self) -> Value {
        Value::Array(vec![self.device.value(), uint_value(self.diskseq)])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [device, diskseq] = array::<2>(value)?;
        Ok(Self {
            device: DeviceNumber::decode(device)?,
            diskseq: uint_in(diskseq, 1..=u64::MAX)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootMount {
    pub mount_id: u64,
    pub device: DeviceNumber,
}

impl RootMount {
    fn value(self) -> Value {
        Value::Array(vec![uint_value(self.mount_id), self.device.value()])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [mount_id, device] = array::<2>(value)?;
        Ok(Self {
            mount_id: uint(mount_id)?,
            device: DeviceNumber::decode(device)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedKernelState {
    pub invocation_id: [u8; 16],
    pub main_pid: u32,
    pub launcher: FdIdentity,
    pub adapter: FdIdentity,
    pub root_mount: RootMount,
    pub root_mapper: BlockIdentity,
    pub root_loop: BlockIdentity,
    pub cgroup: CgroupIdentity,
    pub namespaces: [NamespaceIdentity; 6],
    pub provider_namespaces: [NamespaceIdentity; 6],
    pub observed_fdl1_digest: [u8; 32],
    pub work: Option<WorkMountFacts>,
    pub network_readback: Option<LocalNetworkReadback>,
}

impl ObservedKernelState {
    fn value(&self) -> Value {
        Value::Array(vec![
            bytes_value(&self.invocation_id),
            uint_value(u64::from(self.main_pid)),
            self.launcher.value(),
            self.adapter.value(),
            self.root_mount.value(),
            self.root_mapper.value(),
            self.root_loop.value(),
            cgroup_identity_value(self.cgroup),
            namespaces_value(&self.namespaces),
            namespaces_value(&self.provider_namespaces),
            digest_value(&self.observed_fdl1_digest),
            optional_value(self.work, work_mount_value),
            optional_value(self.network_readback.as_ref(), LocalNetworkReadback::value),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let fields = array::<13>(value)?;
        let state = Self {
            invocation_id: id16(&fields[0])?,
            main_pid: u32_in(&fields[1], 1..=MAX_PID)?,
            launcher: fd_identity(&fields[2])?,
            adapter: fd_identity(&fields[3])?,
            root_mount: RootMount::decode(&fields[4])?,
            root_mapper: BlockIdentity::decode(&fields[5])?,
            root_loop: BlockIdentity::decode(&fields[6])?,
            cgroup: cgroup_identity(&fields[7])?,
            namespaces: namespaces(&fields[8])?,
            provider_namespaces: namespaces(&fields[9])?,
            observed_fdl1_digest: digest(&fields[10])?,
            work: optional(&fields[11], work_mount)?,
            network_readback: None,
        };
        consistent(state.root_mount.device == state.root_mapper.device && state.isolated())
            .and_then(|()| state.with_network_readback(&fields[12]))
    }

    fn with_network_readback(self, value: &Value) -> Result<Self> {
        optional(value, |readback| {
            LocalNetworkReadback::decode(readback, self.namespaces[5], self.provider_namespaces[5])
        })
        .map(|network_readback| Self {
            network_readback,
            ..self
        })
    }

    fn isolated(&self) -> bool {
        self.namespaces
            .iter()
            .zip(&self.provider_namespaces)
            .all(|(unit, provider)| unit != provider)
    }

    pub(super) fn matches_ready(
        &self,
        ready: &LauncherReady,
        provider_namespaces: &[NamespaceIdentity; 6],
    ) -> bool {
        let ready = &ready.fields;
        self.invocation_id == ready.launch_instance_id
            && [self.launcher, self.adapter] == [ready.launcher_identity, ready.adapter_identity]
            && [ready.expected_fdl1_digest, ready.observed_fdl1_digest]
                == [self.observed_fdl1_digest; 2]
            && self.provider_namespaces == *provider_namespaces
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KernelObservationStatus {
    Observed {
        ready1_digest: [u8; 32],
        observation: Box<ObservedKernelState>,
    },
    NotReached,
    ObservationFailed {
        ready1_digest: [u8; 32],
    },
}

impl KernelObservationStatus {
    #[must_use]
    pub const fn code(&self) -> u8 {
        match self {
            Self::Observed { .. } => 0,
            Self::NotReached => 1,
            Self::ObservationFailed { .. } => 2,
        }
    }

    #[must_use]
    pub const fn ready1_digest(&self) -> Option<[u8; 32]> {
        match self {
            Self::Observed { ready1_digest, .. } | Self::ObservationFailed { ready1_digest } => {
                Some(*ready1_digest)
            }
            Self::NotReached => None,
        }
    }

    pub(super) fn facts(&self) -> KernelObservationFacts {
        match self {
            Self::Observed { observation, .. } => KernelObservationFacts::Observed {
                invocation_id: observation.invocation_id,
                cgroup: observation.cgroup,
                work: observation.work,
            },
            Self::NotReached => KernelObservationFacts::NotReached,
            Self::ObservationFailed { .. } => KernelObservationFacts::ObservationFailed,
        }
    }

    fn decode(status: &Value, ready: &Value, observation: &Value) -> Result<Self> {
        match (uint(status)?, optional(ready, digest)?, observation) {
            (1, None, Value::Null) => Ok(Self::NotReached),
            (2, Some(ready1_digest), Value::Null) => Ok(Self::ObservationFailed { ready1_digest }),
            (0, Some(ready1_digest), observation) if observation != &Value::Null => {
                ObservedKernelState::decode(observation).map(|observation| Self::Observed {
                    ready1_digest,
                    observation: Box::new(observation),
                })
            }
            (0..=2, ..) => Err(SandboxProviderProtocolError::InconsistentFields),
            _ => Err(SandboxProviderProtocolError::FieldOutOfBounds),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelObservationEvidenceFields {
    pub attempt_id: [u8; 16],
    pub agr1_digest: [u8; 32],
    pub status: KernelObservationStatus,
    pub requested_configuration_evidence: [u8; 32],
}

impl KernelObservationEvidenceFields {
    fn unsigned(&self) -> Vec<Value> {
        let observation = match &self.status {
            KernelObservationStatus::Observed { observation, .. } => observation.value(),
            KernelObservationStatus::NotReached
            | KernelObservationStatus::ObservationFailed { .. } => Value::Null,
        };
        vec![
            text_value(MAGIC),
            uint_value(1),
            bytes_value(&self.attempt_id),
            digest_value(&self.agr1_digest),
            uint_value(u64::from(self.status.code())),
            optional_value(self.status.ready1_digest().as_ref(), digest_value),
            digest_value(&self.requested_configuration_evidence),
            observation,
        ]
    }

    fn decode(fields: &[Value; 8]) -> Result<Self> {
        Ok(Self {
            attempt_id: id16(&fields[2])?,
            agr1_digest: digest(&fields[3])?,
            status: KernelObservationStatus::decode(&fields[4], &fields[5], &fields[7])?,
            requested_configuration_evidence: digest(&fields[6])?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelObservationEvidence {
    fields: KernelObservationEvidenceFields,
    digest: [u8; 32],
    bytes: Vec<u8>,
}

impl KernelObservationEvidence {
    /// # Errors
    /// Returns a closed protocol error if any record validation rule fails.
    pub fn new(fields: &KernelObservationEvidenceFields) -> Result<Self> {
        seal(MAGIC, fields.unsigned()).and_then(|bytes| Self::from_canonical_cbor(&bytes))
    }

    /// # Errors
    /// Returns a closed protocol error if any record validation rule fails.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        open(
            bytes,
            MAGIC,
            MAX_RECORD_BYTES,
            KernelObservationEvidenceFields::decode,
        )
        .map(|(fields, digest)| Self {
            fields,
            digest,
            bytes: bytes.to_vec(),
        })
    }

    #[must_use]
    pub const fn fields(&self) -> &KernelObservationEvidenceFields {
        &self.fields
    }

    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn fd_identity(value: &Value) -> Result<FdIdentity> {
    FdIdentity::decode(value).and_then(|identity| {
        if identity.valid() {
            Ok(identity)
        } else {
            Err(SandboxProviderProtocolError::FieldOutOfBounds)
        }
    })
}

fn namespaces(value: &Value) -> Result<[NamespaceIdentity; 6]> {
    let [mnt, pid, ipc, uts, user, net] = array::<6>(value)?;
    Ok([
        NamespaceIdentity::decode(mnt)?,
        NamespaceIdentity::decode(pid)?,
        NamespaceIdentity::decode(ipc)?,
        NamespaceIdentity::decode(uts)?,
        NamespaceIdentity::decode(user)?,
        NamespaceIdentity::decode(net)?,
    ])
}

fn namespaces_value(namespaces: &[NamespaceIdentity; 6]) -> Value {
    Value::Array(namespaces.iter().map(|identity| identity.value()).collect())
}

fn work_mount(value: &Value) -> Result<WorkMountFacts> {
    let [mount_id, capacity] = array::<2>(value)?;
    work_mount_parts(mount_id, capacity)
}

pub(super) fn work_mount_parts(mount_id: &Value, capacity: &Value) -> Result<WorkMountFacts> {
    Ok(WorkMountFacts {
        mount_id: uint(mount_id)?,
        capacity_bytes: uint_in(capacity, 1..=u64::MAX)?,
    })
}

fn work_mount_value(work: WorkMountFacts) -> Value {
    Value::Array(vec![
        uint_value(work.mount_id),
        uint_value(work.capacity_bytes),
    ])
}

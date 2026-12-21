use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;

use ciborium::value::Value;

use super::super::{code, code_value, optional, optional_value, u32_in, Result};
use super::NamespaceIdentity;
use crate::sandbox_provider_protocol::codec::{
    array, byte_string, bytes_value, encode, require_canonical_order, text, text_value, uint,
    uint_value,
};
use crate::sandbox_provider_protocol::SandboxProviderProtocolError;

const MAX_KERNEL_ID: u32 = 2_147_483_647;
const MAX_CHAIN_NAME_BYTES: usize = 64;
const LINK_PREFIX: &str = "piglor-";
const INNER_LINK_PREFIX: &str = "piglor-n";
const HOST_LINK_PREFIX: &str = "piglor-h";
const IPV4_SLOT_LENGTH: u8 = 30;
const IPV6_SLOT_LENGTH: u8 = 127;
const SOLICITED_NODE: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 0);
const SOLICITED_NODE_LENGTH: u8 = 104;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ReadbackPrefix {
    pub address: IpAddr,
    pub length: u8,
}

impl ReadbackPrefix {
    const fn new(address: IpAddr, length: u8) -> Self {
        Self { address, length }
    }

    fn value(self) -> Value {
        Value::Array(vec![
            address_value(self.address),
            uint_value(u64::from(self.length)),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [address, length] = array::<2>(value)?;
        let address = ip_address(address)?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        u8_in(length, width).map(|length| Self { address, length })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadbackVethEnd {
    pub index: u32,
    pub name: String,
    pub peer_index: u32,
    pub peer_netnsid: u32,
}

impl ReadbackVethEnd {
    fn value(&self) -> Value {
        Value::Array(vec![
            uint_value(u64::from(self.index)),
            text_value(&self.name),
            uint_value(u64::from(self.peer_index)),
            uint_value(u64::from(self.peer_netnsid)),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [index, name, peer_index, peer_netnsid] = array::<4>(value)?;
        Ok(Self {
            index: interface_index(index)?,
            name: link_name(name)?,
            peer_index: interface_index(peer_index)?,
            peer_netnsid: netnsid(peer_netnsid)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ReadbackRoute {
    pub destination: ReadbackPrefix,
    pub gateway: Option<IpAddr>,
}

impl ReadbackRoute {
    fn value(self) -> Value {
        Value::Array(vec![
            self.destination.value(),
            optional_value(self.gateway, address_value),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [destination, gateway] = array::<2>(value)?;
        Ok(Self {
            destination: ReadbackPrefix::decode(destination)?,
            gateway: optional(gateway, ip_address)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ReadbackFirewallHook {
    Input = 0,
    Forward = 1,
    Output = 2,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ReadbackFirewallPolicy {
    Accept = 0,
    Drop = 1,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ReadbackFirewallBase {
    pub hook: ReadbackFirewallHook,
    pub priority: i32,
    pub policy: ReadbackFirewallPolicy,
}

impl ReadbackFirewallBase {
    const fn dropping(hook: ReadbackFirewallHook) -> Self {
        Self {
            hook,
            priority: 0,
            policy: ReadbackFirewallPolicy::Drop,
        }
    }

    fn value(self) -> Value {
        Value::Array(vec![
            code_value(self.hook),
            Value::Integer(self.priority.into()),
            code_value(self.policy),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [hook, priority, policy] = array::<3>(value)?;
        Ok(Self {
            hook: code(hook)?,
            priority: integer(priority).and_then(|priority| {
                i32::try_from(priority).map_err(|_| SandboxProviderProtocolError::FieldOutOfBounds)
            })?,
            policy: code(policy)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReadbackFirewallRule {
    AcceptEstablished,
    AcceptNeighbourDiscovery,
    SendNeighbourDiscovery { destination: Ipv6Addr, length: u8 },
    AcceptTcp(SocketAddr),
}

impl ReadbackFirewallRule {
    fn value(self) -> Value {
        Value::Array(match self {
            Self::AcceptEstablished => vec![uint_value(0)],
            Self::AcceptNeighbourDiscovery => vec![uint_value(1)],
            Self::SendNeighbourDiscovery {
                destination,
                length,
            } => vec![
                uint_value(2),
                bytes_value(&destination.octets()),
                uint_value(u64::from(length)),
            ],
            Self::AcceptTcp(endpoint) => vec![
                uint_value(3),
                address_value(endpoint.ip()),
                uint_value(u64::from(endpoint.port())),
            ],
        })
    }

    fn decode(value: &Value) -> Result<Self> {
        let items = items(value, 1..=3)?;
        match (uint(&items[0])?, &items[1..]) {
            (0, []) => Ok(Self::AcceptEstablished),
            (1, []) => Ok(Self::AcceptNeighbourDiscovery),
            (2, [destination, length]) => Ok(Self::SendNeighbourDiscovery {
                destination: <[u8; 16]>::try_from(byte_string(destination)?)
                    .map(Ipv6Addr::from)
                    .map_err(|_| SandboxProviderProtocolError::FieldOutOfBounds)?,
                length: u8_in(length, 128)?,
            }),
            (3, [address, port]) => endpoint_parts(address, port).map(Self::AcceptTcp),
            (0..=3, _) => Err(SandboxProviderProtocolError::InvalidEncoding),
            _ => Err(SandboxProviderProtocolError::FieldOutOfBounds),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ReadbackFirewallChain {
    pub name: String,
    pub base: Option<ReadbackFirewallBase>,
    pub rules: Vec<ReadbackFirewallRule>,
}

impl ReadbackFirewallChain {
    fn value(&self) -> Value {
        Value::Array(vec![
            text_value(&self.name),
            optional_value(self.base, ReadbackFirewallBase::value),
            list_value(&self.rules, |rule| rule.value()),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let [name, base, rules] = array::<3>(value)?;
        let name = text(name)?;
        if !(1..=MAX_CHAIN_NAME_BYTES).contains(&name.len()) {
            return Err(SandboxProviderProtocolError::FieldOutOfBounds);
        }
        Ok(Self {
            name: name.to_owned(),
            base: optional(base, ReadbackFirewallBase::decode)?,
            rules: items(rules, 0..=usize::MAX)?
                .iter()
                .map(ReadbackFirewallRule::decode)
                .collect::<Result<_>>()?,
        })
    }

    fn dropping(name: &str, hook: ReadbackFirewallHook, rules: Vec<ReadbackFirewallRule>) -> Self {
        Self {
            name: name.to_owned(),
            base: Some(ReadbackFirewallBase::dropping(hook)),
            rules,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalNetworkReadback {
    pub namespace: NamespaceIdentity,
    pub namespace_netnsid: u32,
    pub host_netnsid: u32,
    pub loopback_index: u32,
    pub inner: ReadbackVethEnd,
    pub host: ReadbackVethEnd,
    pub inner_addresses: Vec<ReadbackPrefix>,
    pub host_addresses: Vec<ReadbackPrefix>,
    pub routes: Vec<ReadbackRoute>,
    pub firewall_generation: u32,
    pub chains: Vec<ReadbackFirewallChain>,
    pub egress_allowed: Vec<SocketAddr>,
    pub egress_masqueraded: Vec<SocketAddr>,
}

#[derive(Clone, Copy)]
struct Slot {
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
}

impl Slot {
    fn ipv4(self, offset: u32) -> ReadbackPrefix {
        ReadbackPrefix::new(
            IpAddr::V4(Ipv4Addr::from(u32::from(self.ipv4).wrapping_add(offset))),
            IPV4_SLOT_LENGTH,
        )
    }

    fn ipv6(self, offset: u128) -> ReadbackPrefix {
        ReadbackPrefix::new(
            IpAddr::V6(Ipv6Addr::from(u128::from(self.ipv6).wrapping_add(offset))),
            IPV6_SLOT_LENGTH,
        )
    }

    fn allocatable(self) -> bool {
        u32::from(self.ipv4) % 4 == 0
            && self.ipv4.is_private()
            && u128::from(self.ipv6) % 2 == 0
            && self.ipv6.is_unique_local()
    }
}

impl LocalNetworkReadback {
    #[must_use]
    pub fn canonicalized(mut self) -> Self {
        // A value that cannot be encoded sorts first; the decoder then
        // refuses the record, so it is never accepted.
        self.inner_addresses
            .sort_by_cached_key(|prefix| encode(&prefix.value()).ok());
        self.host_addresses
            .sort_by_cached_key(|prefix| encode(&prefix.value()).ok());
        self.routes
            .sort_by_cached_key(|route| encode(&route.value()).ok());
        self.chains
            .sort_by_cached_key(|chain| encode(&chain.value()).ok());
        self.egress_allowed
            .sort_by_cached_key(|endpoint| encode(&endpoint_value(*endpoint)).ok());
        self.egress_masqueraded
            .sort_by_cached_key(|endpoint| encode(&endpoint_value(*endpoint)).ok());
        self
    }

    pub(super) fn value(&self) -> Value {
        Value::Array(vec![
            self.namespace.value(),
            uint_value(u64::from(self.namespace_netnsid)),
            uint_value(u64::from(self.host_netnsid)),
            uint_value(u64::from(self.loopback_index)),
            self.inner.value(),
            self.host.value(),
            list_value(&self.inner_addresses, |prefix| prefix.value()),
            list_value(&self.host_addresses, |prefix| prefix.value()),
            list_value(&self.routes, |route| route.value()),
            uint_value(u64::from(self.firewall_generation)),
            list_value(&self.chains, ReadbackFirewallChain::value),
            list_value(&self.egress_allowed, |endpoint| endpoint_value(*endpoint)),
            list_value(&self.egress_masqueraded, |endpoint| {
                endpoint_value(*endpoint)
            }),
        ])
    }

    pub(super) fn decode(
        value: &Value,
        unit_network: NamespaceIdentity,
        provider_network: NamespaceIdentity,
    ) -> Result<Self> {
        let fields = array::<13>(value)?;
        let readback = Self {
            namespace: NamespaceIdentity::decode(&fields[0])?,
            namespace_netnsid: netnsid(&fields[1])?,
            host_netnsid: netnsid(&fields[2])?,
            loopback_index: interface_index(&fields[3])?,
            inner: ReadbackVethEnd::decode(&fields[4])?,
            host: ReadbackVethEnd::decode(&fields[5])?,
            inner_addresses: sorted(&fields[6], 2..=2, ReadbackPrefix::decode)?,
            host_addresses: sorted(&fields[7], 2..=2, ReadbackPrefix::decode)?,
            routes: sorted(&fields[8], 2..=usize::MAX, ReadbackRoute::decode)?,
            firewall_generation: u32_in(&fields[9], 0..=u32::MAX)?,
            chains: sorted(&fields[10], 3..=3, ReadbackFirewallChain::decode)?,
            egress_allowed: sorted(&fields[11], 0..=usize::MAX, endpoint)?,
            egress_masqueraded: sorted(&fields[12], 0..=usize::MAX, endpoint)?,
        };
        if readback.namespace == unit_network
            || readback.namespace == provider_network
            || !readback.cross_linked()
            || !readback.slot_named()
            || readback.slot().is_none()
        {
            return Err(SandboxProviderProtocolError::InconsistentFields);
        }
        Ok(readback)
    }

    const fn cross_linked(&self) -> bool {
        self.inner.peer_index == self.host.index
            && self.host.peer_index == self.inner.index
            && self.inner.peer_netnsid == self.host_netnsid
            && self.host.peer_netnsid == self.namespace_netnsid
    }

    fn slot_named(&self) -> bool {
        self.inner
            .name
            .strip_prefix(INNER_LINK_PREFIX)
            .is_some_and(|slot| self.host.name.strip_prefix(HOST_LINK_PREFIX) == Some(slot))
    }

    fn slot(&self) -> Option<Slot> {
        let [ReadbackPrefix {
            address: IpAddr::V4(host_ipv4),
            length: IPV4_SLOT_LENGTH,
        }, ReadbackPrefix {
            address: IpAddr::V6(host_ipv6),
            length: IPV6_SLOT_LENGTH,
        }] = self.host_addresses.as_slice()
        else {
            return None;
        };
        let slot = Slot {
            ipv4: Ipv4Addr::from(u32::from(*host_ipv4).wrapping_sub(1)),
            ipv6: *host_ipv6,
        };
        (slot.allocatable() && self.inner_addresses == [slot.ipv4(2), slot.ipv6(1)]).then_some(slot)
    }

    pub(in crate::sandbox_provider_protocol::evidence) fn planned(
        &self,
        endpoints: &[SocketAddr],
    ) -> bool {
        // `SocketAddr` order is canonical encoding order: IPv4 first, then
        // the address bytes, then the port.
        let endpoints = endpoints
            .iter()
            .map(|endpoint| SocketAddr::new(endpoint.ip().to_canonical(), endpoint.port()))
            .collect::<BTreeSet<_>>();
        let ipv4 = endpoints
            .iter()
            .copied()
            .filter(SocketAddr::is_ipv4)
            .collect::<Vec<_>>();
        self.slot().is_some_and(|slot| {
            self.routes.iter().copied().collect::<BTreeSet<_>>() == routes(slot, &endpoints)
                && self.chains.iter().collect::<BTreeSet<_>>()
                    == chains(slot, &endpoints).iter().collect()
        }) && self.egress_allowed == ipv4
            && self.egress_masqueraded == ipv4
    }
}

fn routes(slot: Slot, endpoints: &BTreeSet<SocketAddr>) -> BTreeSet<ReadbackRoute> {
    let connected = [slot.ipv4(0), slot.ipv6(0)].map(|destination| ReadbackRoute {
        destination,
        gateway: None,
    });
    let hosts = endpoints.iter().map(|endpoint| {
        let (length, gateway) = match endpoint {
            SocketAddr::V4(_) => (32, slot.ipv4(1).address),
            SocketAddr::V6(_) => (128, IpAddr::V6(slot.ipv6)),
        };
        ReadbackRoute {
            destination: ReadbackPrefix::new(endpoint.ip(), length),
            gateway: Some(gateway),
        }
    });
    connected.into_iter().chain(hosts).collect()
}

fn chains(slot: Slot, endpoints: &BTreeSet<SocketAddr>) -> [ReadbackFirewallChain; 3] {
    let neighbour = |destination, length| ReadbackFirewallRule::SendNeighbourDiscovery {
        destination,
        length,
    };
    let output = [
        neighbour(SOLICITED_NODE, SOLICITED_NODE_LENGTH),
        neighbour(slot.ipv6, 128),
    ]
    .into_iter()
    .chain(
        endpoints
            .iter()
            .copied()
            .map(ReadbackFirewallRule::AcceptTcp),
    )
    .collect();
    [
        ReadbackFirewallChain::dropping(
            "input",
            ReadbackFirewallHook::Input,
            vec![
                ReadbackFirewallRule::AcceptEstablished,
                ReadbackFirewallRule::AcceptNeighbourDiscovery,
            ],
        ),
        ReadbackFirewallChain::dropping("forward", ReadbackFirewallHook::Forward, Vec::new()),
        ReadbackFirewallChain::dropping("output", ReadbackFirewallHook::Output, output),
    ]
}

fn items(value: &Value, count: RangeInclusive<usize>) -> Result<&[Value]> {
    let Value::Array(items) = value else {
        return Err(SandboxProviderProtocolError::InvalidEncoding);
    };
    if count.contains(&items.len()) {
        Ok(items)
    } else {
        Err(SandboxProviderProtocolError::FieldOutOfBounds)
    }
}

fn sorted<T>(
    value: &Value,
    count: RangeInclusive<usize>,
    decode: impl Fn(&Value) -> Result<T>,
) -> Result<Vec<T>> {
    let items = items(value, count)?;
    let decoded = items.iter().map(decode).collect::<Result<Vec<_>>>()?;
    require_canonical_order(items).map(|()| decoded)
}

fn list_value<T>(items: &[T], value: impl Fn(&T) -> Value) -> Value {
    Value::Array(items.iter().map(value).collect())
}

fn ip_address(value: &Value) -> Result<IpAddr> {
    let bytes = byte_string(value)?;
    <[u8; 4]>::try_from(bytes)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
        .map_err(|_| SandboxProviderProtocolError::FieldOutOfBounds)
}

fn address_value(address: IpAddr) -> Value {
    match address {
        IpAddr::V4(address) => bytes_value(&address.octets()),
        IpAddr::V6(address) => bytes_value(&address.octets()),
    }
}

fn endpoint(value: &Value) -> Result<SocketAddr> {
    let [address, port] = array::<2>(value)?;
    endpoint_parts(address, port)
}

fn endpoint_parts(address: &Value, port: &Value) -> Result<SocketAddr> {
    let address = ip_address(address)?;
    uint(port).and_then(|port| {
        u16::try_from(port)
            .ok()
            .filter(|port| *port != 0)
            .map(|port| SocketAddr::new(address, port))
            .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)
    })
}

fn endpoint_value(endpoint: SocketAddr) -> Value {
    Value::Array(vec![
        address_value(endpoint.ip()),
        uint_value(u64::from(endpoint.port())),
    ])
}

fn u8_in(value: &Value, maximum: u8) -> Result<u8> {
    uint(value).and_then(|number| {
        u8::try_from(number)
            .ok()
            .filter(|number| *number <= maximum)
            .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)
    })
}

fn integer(value: &Value) -> Result<i128> {
    let Value::Integer(number) = value else {
        return Err(SandboxProviderProtocolError::InvalidEncoding);
    };
    Ok(i128::from(*number))
}

fn netnsid(value: &Value) -> Result<u32> {
    integer(value).and_then(|number| {
        u32::try_from(number)
            .ok()
            .filter(|number| *number <= MAX_KERNEL_ID)
            .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)
    })
}

fn interface_index(value: &Value) -> Result<u32> {
    u32_in(value, 1..=MAX_KERNEL_ID)
}

fn link_name(value: &Value) -> Result<String> {
    let name = text(value)?;
    let slot = name
        .strip_prefix(LINK_PREFIX)
        .and_then(|end| end.strip_prefix(['n', 'h']));
    if slot.is_some_and(slot_number) {
        Ok(name.to_owned())
    } else {
        Err(SandboxProviderProtocolError::FieldOutOfBounds)
    }
}

fn slot_number(digits: &str) -> bool {
    (1..=5).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
}

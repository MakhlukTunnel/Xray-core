//! Windows Filtering Platform leak blocking, following
//! `proxy/tun/tun_windows_wfp.go` in official Xray-core.
//!
//! The filter selection logic (which expanded `autoSystemWfpBlockLeak`
//! values apply over which IP version, what the local network is, which
//! DNS servers lie outside the TUN) and the `#[repr(C)]` layouts of the
//! structures handed to `fwpuclnt.dll` are ported and tested on every
//! platform. Installing the filters through the WFP engine is not yet
//! ported: [`block_leaks`] returns `Unsupported` on every platform,
//! including Windows, rather than pretending the leaks are blocked.
#![allow(dead_code)]

use super::wfp_block::{Leak, all_addresses, parse_leak};
use crate::common::errors::{Error, Result};
use crate::common::ipnet::IpNet;
use std::net::IpAddr;

// fwptypes.h and fwpmtypes.h
pub(crate) const RPC_C_AUTHN_WINNT: u32 = 10;
pub(crate) const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;
pub(crate) const FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT: u32 = 8;

pub(crate) const FWP_UINT8: u32 = 1;
pub(crate) const FWP_UINT16: u32 = 2;
pub(crate) const FWP_UINT32: u32 = 3;
pub(crate) const FWP_UINT64: u32 = 4;
pub(crate) const FWP_BYTE_ARRAY16_TYPE: u32 = 11;
pub(crate) const FWP_BYTE_BLOB_TYPE: u32 = 12;
pub(crate) const FWP_SECURITY_DESCRIPTOR_TYPE: u32 = 14;
pub(crate) const FWP_V4_ADDR_MASK: u32 = 0x100;
pub(crate) const FWP_V6_ADDR_MASK: u32 = 0x101;
pub(crate) const FWP_RANGE_TYPE: u32 = 0x102;

pub(crate) const FWP_MATCH_EQUAL: u32 = 0;
pub(crate) const FWP_MATCH_RANGE: u32 = 5;
pub(crate) const FWP_MATCH_FLAGS_ALL_SET: u32 = 6;

pub(crate) const FWP_CONDITION_FLAG_IS_LOOPBACK: u32 = 1;

pub(crate) const FWP_ACTION_BLOCK: u32 = 0x1001;
pub(crate) const FWP_ACTION_PERMIT: u32 = 0x1002;

/// A Windows GUID, as laid out in memory (`windows.GUID` in Go).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
    Guid {
        data1,
        data2,
        data3,
        data4,
    }
}

// fwpmu.h layer and condition keys.
pub(crate) const FWPM_LAYER_ALE_AUTH_CONNECT_V4: Guid = guid(
    0xc38d57d1,
    0x05a7,
    0x4c33,
    [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
);
pub(crate) const FWPM_LAYER_ALE_AUTH_CONNECT_V6: Guid = guid(
    0x4a72393b,
    0x319f,
    0x44bc,
    [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
);
pub(crate) const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4: Guid = guid(
    0xe1cd9fe7,
    0xf4b5,
    0x4273,
    [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
);
pub(crate) const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6: Guid = guid(
    0xa3b42c97,
    0x9f04,
    0x4672,
    [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
);
pub(crate) const FWPM_CONDITION_FLAGS: Guid = guid(
    0x632ce23b,
    0x5167,
    0x435c,
    [0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c],
);
pub(crate) const FWPM_CONDITION_IP_ARRIVAL_INTERFACE: Guid = guid(
    0x618a9b6d,
    0x386b,
    0x4136,
    [0xad, 0x6e, 0xb5, 0x15, 0x87, 0xcf, 0xb1, 0xcd],
);
pub(crate) const FWPM_CONDITION_IP_LOCAL_INTERFACE: Guid = guid(
    0x4cd62a49,
    0x59c3,
    0x4969,
    [0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4],
);
/// Also FWPM_CONDITION_ICMP_TYPE.
pub(crate) const FWPM_CONDITION_IP_LOCAL_PORT: Guid = guid(
    0x0c1ba1af,
    0x5765,
    0x453f,
    [0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b],
);
pub(crate) const FWPM_CONDITION_IP_NEXTHOP_INTERFACE: Guid = guid(
    0x93ae8f5b,
    0x7f6f,
    0x4719,
    [0x98, 0xc8, 0x14, 0xe9, 0x74, 0x29, 0xef, 0x04],
);
pub(crate) const FWPM_CONDITION_IP_PROTOCOL: Guid = guid(
    0x3971ef2b,
    0x623e,
    0x4f9a,
    [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
);
pub(crate) const FWPM_CONDITION_IP_REMOTE_ADDRESS: Guid = guid(
    0xb235ae9a,
    0x1d64,
    0x49b8,
    [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45],
);
/// Also FWPM_CONDITION_ICMP_CODE.
pub(crate) const FWPM_CONDITION_IP_REMOTE_PORT: Guid = guid(
    0xc35a604d,
    0xd22b,
    0x4e1a,
    [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
);
pub(crate) const FWPM_CONDITION_ALE_APP_ID: Guid = guid(
    0xd78e1e87,
    0x8644,
    0x4ea5,
    [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71],
);
pub(crate) const FWPM_CONDITION_ALE_USER_ID: Guid = guid(
    0xaf043a0a,
    0xb34d,
    0x4f86,
    [0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66],
);

/// The SID of Windows' DNS Client service, `NT SERVICE\Dnscache`.
/// Service SIDs derive from the service name, so it is the same
/// everywhere.
pub(crate) const DNS_CLIENT_SID: &str =
    "S-1-5-80-859482183-879914841-863379149-1145462774-2388618682";

/// ff02::1:2, where DHCPv6 clients send to.
pub(crate) const IPV6_ALL_DHCPV6_SERVERS: [u8; 16] =
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x02];

// The structures below are handed to fwpuclnt.dll as they are, so their
// layout has to match what MSVC produces. `tun_windows_test` checks the
// sizes and offsets against the Go test's table.

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpByteBlob {
    pub size: u32,
    pub data: *mut u8,
}

/// FWP_VALUE0 as well as FWP_CONDITION_VALUE0. Their union holds a scalar
/// of at most 32 bits, or a pointer for the larger types.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpValue0 {
    pub typ: u32,
    pub value: usize,
}

/// FWP_RANGE0, which an FWP_RANGE_TYPE condition points to.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpRange0 {
    pub low: FwpValue0,
    pub high: FwpValue0,
}

/// FWP_V4_ADDR_AND_MASK, in host byte order.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpV4AddrAndMask {
    pub addr: u32,
    pub mask: u32,
}

/// FWP_V6_ADDR_AND_MASK.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpV6AddrAndMask {
    pub addr: [u8; 16],
    pub prefix_length: u8,
}

/// What "allexceptlan" leaves to the local network: private and
/// link-local addresses, and multicast and broadcast, which discovery
/// on it uses.
pub(crate) fn lan_prefixes() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect()
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpmDisplayData0 {
    pub name: *mut u16,
    pub description: *mut u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpmSession0 {
    pub session_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub txn_wait_timeout_in_msec: u32,
    pub process_id: u32,
    pub sid: *mut core::ffi::c_void,
    pub username: *mut u16,
    pub kernel_mode: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpmSublayer0 {
    pub sub_layer_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub provider_key: *mut Guid,
    pub provider_data: FwpByteBlob,
    pub weight: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpmFilterCondition0 {
    pub field_key: Guid,
    pub match_type: u32,
    pub condition_value: FwpValue0,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpmAction0 {
    pub typ: u32,
    pub filter_type: Guid,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FwpmFilter0 {
    pub filter_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub provider_key: *mut Guid,
    pub provider_data: FwpByteBlob,
    pub layer_key: Guid,
    pub sub_layer_key: Guid,
    pub weight: FwpValue0,
    pub num_filter_conditions: u32,
    pub filter_condition: *mut FwpmFilterCondition0,
    pub action: FwpmAction0,
    // C aligns the following union to 8 bytes, as it holds a UINT64.
    pub _align_provider_context: u32,
    pub provider_context_key: Guid,
    pub reserved: *mut Guid,
    // And filter_id as well, also on 32-bit.
    pub _align_filter_id: [u8; 8 - core::mem::size_of::<usize>()],
    pub filter_id: u64,
    pub effective_weight: FwpValue0,
}

/// An equal-match filter condition (Go `condition`).
pub(crate) fn condition(field: Guid, typ: u32, value: usize) -> FwpmFilterCondition0 {
    FwpmFilterCondition0 {
        field_key: field,
        match_type: FWP_MATCH_EQUAL,
        condition_value: FwpValue0 { typ, value },
    }
}

/// The values of `autoSystemWfpBlockLeak` that blockLeaks keeps from
/// leaving outside the TUN (Go `leakFilters`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LeakFilters(pub Vec<Leak>);

/// Turns expanded `autoSystemWfpBlockLeak` values into the filters for a
/// TUN that the routes of `route4` (IPv4) and `route6` (IPv6) lead to,
/// which leave "misconfigtun" over the IP versions without such routes
/// only (Go `newLeakFilters`).
pub(crate) fn new_leak_filters(leaks: &[String], route4: bool, route6: bool) -> LeakFilters {
    let mut block: Vec<Leak> = Vec::new();
    for value in leaks {
        let Some(mut leak) = parse_leak(value) else {
            continue;
        };
        if leak.name == "misconfigtun" {
            let (mut unrouted4, mut unrouted6) = (!route4, !route6);
            if let Some(prefix) = leak.prefix {
                unrouted4 = unrouted4 && matches!(prefix, IpNet::V4(_));
                unrouted6 = unrouted6 && matches!(prefix, IpNet::V6(_));
            }
            if !unrouted4 && !unrouted6 {
                continue;
            } else if leak.prefix.is_none() && !unrouted4 {
                leak.prefix = Some(all_addresses(true));
            } else if leak.prefix.is_none() && !unrouted6 {
                leak.prefix = Some(all_addresses(false));
            }
        }
        if !block.contains(&leak) {
            block.push(leak);
        }
    }
    LeakFilters(block)
}

impl std::fmt::Display for LeakFilters {
    /// Lists what this keeps inside the TUN, or is empty for nothing.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let values: Vec<String> = self.0.iter().map(Leak::to_string).collect();
        write!(f, "{}", values.join(", "))
    }
}

impl LeakFilters {
    /// Whether this keeps the system's DNS inside the TUN, to at least
    /// some addresses: port 53, the DNS Client service, or everything
    /// ("all"), though not everything but the local network
    /// ("allexceptlan"), where a resolver like the router's may be
    /// (Go `systemDNS`).
    pub fn system_dns(&self) -> bool {
        self.0.iter().any(Leak::blocks_dns)
    }

    /// The CIDRs of the values named `name` over an IP version
    /// (Go `prefixes`).
    pub fn prefixes(&self, name: &str, ipv6: bool) -> Vec<IpNet> {
        self.0
            .iter()
            .filter(|leak| leak.name == name)
            .filter_map(|leak| leak.over(ipv6))
            .collect()
    }
}

/// The parts of the LAN prefixes that lie in any of `prefixes`: two
/// prefixes either share no address, or one holds the other
/// (Go `lanWithin`).
pub(crate) fn lan_within(prefixes: &[IpNet]) -> Vec<IpNet> {
    let mut parts: Vec<IpNet> = Vec::new();
    for lan in lan_prefixes() {
        for prefix in prefixes {
            if !prefix.contains(&lan.network()) && !lan.contains(&prefix.network()) {
                continue; // no overlap
            }
            let part = if prefix.prefix_len() > lan.prefix_len() {
                *prefix
            } else {
                lan
            };
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
    }
    parts
}

/// Whether Windows' DNS Client service may send its queries over HTTPS
/// or TLS, and so to any port, which it does since Windows 11 and
/// Server 2022 (build 20348). The build number is only readable on
/// Windows; elsewhere this is false and unused.
pub(crate) fn dns_client_uses_any_port(build: u32) -> bool {
    build >= 20348
}

// The weights of the filters of blockLeaks, the heaviest matching one of
// which decides.
pub(crate) const WEIGHT_ALL_EXCEPT_LAN: u8 = 0; // block "allexceptlan"
pub(crate) const WEIGHT_LAN: u8 = 1; // permit its local network
pub(crate) const WEIGHT_DNS_CLIENT: u8 = 2; // block "windnsclient"
pub(crate) const WEIGHT_LOCAL_LINK: u8 = 3; // permit its mDNS and LLMNR
pub(crate) const WEIGHT_BLOCK: u8 = 4; // block the other values
pub(crate) const WEIGHT_PERMIT: u8 = 5; // permit what always stays allowed, and the TUN

/// Installs the WFP filters that keep `block` from leaving outside the
/// TUN interface `tun_luid` (Go `blockLeaks`).
///
/// Not yet ported: the fwpuclnt.dll engine calls have no counterpart
/// here, so this fails honestly instead of reporting the leaks blocked.
/// The selection of what would be blocked is [`new_leak_filters`].
pub(crate) fn block_leaks(_tun_luid: u64, _block: &LeakFilters) -> Result<()> {
    Err(Error::Unsupported(
        "WFP leak blocking (tun_windows_wfp) is not yet ported".into(),
    ))
}

/// The servers whose queries `block` blocks: those outside all of
/// `prefixes`, the TUN's own subnets and routes, as queries to them
/// cannot go through the TUN, and inside the CIDR of a value that keeps
/// DNS inside the TUN, or of "misconfigtun". Loopback ones, local
/// resolvers, are not among them, as loopback stays allowed
/// (Go `dnsOutsideTUN`).
pub(crate) fn dns_outside_tun(
    servers: &[IpAddr],
    prefixes: &[IpNet],
    block: &LeakFilters,
) -> Vec<IpAddr> {
    let mut outside = Vec::new();
    for server in servers {
        let server = match server {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(*server, IpAddr::V4),
            v4 => *v4,
        };
        if server.is_loopback() || prefixes.iter().any(|p| p.contains(&server)) {
            continue;
        }
        let blocked = block.0.iter().any(|leak| {
            leak.over(server.is_ipv6())
                .is_some_and(|prefix| prefix.contains(&server))
                && (leak.blocks_dns() || leak.name == "misconfigtun")
        });
        if blocked {
            outside.push(server);
        }
    }
    outside
}

/// Drops the answers Windows cached so far, like `ipconfig /flushdns`
/// (Go `flushDNSCache`). Not yet ported with the rest of the WFP engine
/// calls; fails honestly.
pub(crate) fn flush_dns_cache() -> Result<()> {
    Err(Error::Unsupported(
        "DnsFlushResolverCache (tun_windows_wfp) is not yet ported".into(),
    ))
}

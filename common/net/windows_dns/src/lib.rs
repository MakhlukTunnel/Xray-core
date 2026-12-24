//! Safe wrapper over `GetAdaptersAddresses` for the localdns system
//! resolver and the network-interface listing on Windows.
//!
//! The main xray-rs crate forbids `unsafe` code, so the IpHelper FFI
//! lives here behind a safe API returning owned addresses, mirroring
//! the darwin_libproc helper. On non-Windows targets the function
//! returns an empty list, which keeps this crate type-checkable on
//! the Linux dev/VPS hosts; the Windows FFI itself can only be
//! exercised on Windows.

use std::net::IpAddr;

/// DNS server addresses configured on up adapters, in adapter order,
/// deduplicated. Empty when the query fails or off Windows.
#[cfg(not(windows))]
pub fn dns_servers() -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(windows)]
pub fn dns_servers() -> Vec<IpAddr> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    const AF_UNSPEC: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    let mut buffer = vec![0u8; size as usize];
    loop {
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            buffer.resize(size as usize, 0);
            continue;
        }
        if result != 0 {
            return Vec::new();
        }
        break;
    }
    let mut servers: Vec<IpAddr> = Vec::new();
    let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !adapter.is_null() {
        let current = unsafe { &*adapter };
        if current.OperStatus == IfOperStatusUp {
            let mut dns = current.FirstDnsServerAddress;
            while !dns.is_null() {
                let entry = unsafe { &*dns };
                if let Some(ip) = sockaddr_ip(
                    entry.Address.lpSockaddr as *const u8,
                    entry.Address.iSockaddrLength,
                ) {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
                dns = entry.Next;
            }
        }
        adapter = current.Next;
    }
    servers
}

/// Parse an AF_INET / AF_INET6 sockaddr from raw bytes.
#[cfg(windows)]
fn sockaddr_ip(raw: *const u8, length: i32) -> Option<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if raw.is_null() || length < 2 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(raw, length as usize) };
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    match family {
        // AF_INET: family, port, addr[4]
        2 if bytes.len() >= 8 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[4], bytes[5], bytes[6], bytes[7],
        ))),
        // AF_INET6: family, port, flowinfo, addr[16], scope
        23 if bytes.len() >= 24 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// One unicast address of an adapter, owned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceAddr {
    V4 {
        ip: std::net::Ipv4Addr,
        broadcast: Option<std::net::Ipv4Addr>,
        netmask: Option<std::net::Ipv4Addr>,
    },
    V6 {
        ip: std::net::Ipv6Addr,
    },
}

/// One adapter from `GetAdaptersAddresses`, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub addr: Vec<InterfaceAddr>,
    pub mac_addr: Option<String>,
    pub index: u32,
    pub internal: bool,
}

/// List adapters with their unicast addresses (the surface the
/// removed `network-interface` crate exposed on Windows: friendly
/// name, LUID-derived index, uppercase MAC, IPv4 netmask from the
/// on-link prefix length, broadcast from the prefix list). The
/// error message matches that crate's `Error` display.
#[cfg(not(windows))]
pub fn interfaces() -> Result<Vec<Interface>, String> {
    Err("Failed to execute `GetAdapterAddresses`. Received error code `-1`".to_string())
}

#[cfg(windows)]
pub fn interfaces() -> Result<Vec<Interface>, String> {
    use std::net::Ipv4Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToIndex, ConvertLengthToIpv4Mask, GAA_FLAG_INCLUDE_PREFIX,
        GetAdaptersAddresses, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    };

    const AF_UNSPEC: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    // Allocate a 15 KB buffer to start with, retry on overflow.
    let mut size: u32 = 15000;
    let mut buffer = vec![0u8; size as usize];
    let mut tries = 1;
    loop {
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        match result {
            0 => break,
            ERROR_BUFFER_OVERFLOW if tries < 10 => {
                tries += 1;
                buffer.resize(size as usize, 0);
            }
            code => {
                return Err(format!(
                    "Failed to execute `GetAdapterAddresses`. Received error code `{code}`"
                ));
            }
        }
    }

    let mut interfaces = Vec::new();
    let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !adapter.is_null() {
        let current = unsafe { &*adapter };
        // FriendlyName is a NUL-terminated UTF-16 string.
        let name = {
            let mut len = 0usize;
            while unsafe { *current.FriendlyName.0.add(len) } != 0 {
                len += 1;
            }
            let units = unsafe { std::slice::from_raw_parts(current.FriendlyName.0, len) };
            String::from_utf16(units)
                .map_err(|err| format!("Failed to parse bytes into UTF-16 characters. `{err}`"))?
        };
        let mut index = 0u32;
        let converted = unsafe { ConvertInterfaceLuidToIndex(&current.Luid, &mut index) };
        if converted.0 != 0 {
            return Err(format!(
                "Failed to execute `ConvertInterfaceLuidToIndex`. Received error code `{}`",
                converted.0
            ));
        }
        let mac_addr = match current.PhysicalAddressLength as usize {
            0 => None,
            len => Some(
                current.PhysicalAddress[..len.min(8)]
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            ),
        };
        // IPv4 prefix entries come in triples per address: host,
        // subnet, broadcast. Collect them for broadcast lookup.
        let mut prefixes_v4: Vec<Ipv4Addr> = Vec::new();
        let mut prefix = current.FirstPrefix;
        while !prefix.is_null() {
            let entry = unsafe { &*prefix };
            if let Some(IpAddr::V4(ip)) = sockaddr_ip(
                entry.Address.lpSockaddr as *const u8,
                entry.Address.iSockaddrLength,
            ) {
                prefixes_v4.push(ip);
            }
            prefix = entry.Next;
        }
        let broadcast_of = |ip: Ipv4Addr| -> Option<Ipv4Addr> {
            // The subnet entry (index 3n+1) equals the unicast
            // address with host bits masked; the old crate matched
            // it against the unicast address itself and took the
            // following entry as broadcast.
            prefixes_v4
                .iter()
                .enumerate()
                .find(|(i, entry)| i % 3 == 1 && **entry == ip)
                .and_then(|(i, _)| prefixes_v4.get(i + 1).copied())
        };
        let mut addr = Vec::new();
        let mut unicast = current.FirstUnicastAddress;
        while !unicast.is_null() {
            let entry = unsafe { &*unicast };
            match sockaddr_ip(
                entry.Address.lpSockaddr as *const u8,
                entry.Address.iSockaddrLength,
            ) {
                Some(IpAddr::V4(ip)) => {
                    let mut mask = 0u32;
                    let _ = unsafe {
                        ConvertLengthToIpv4Mask(u32::from(entry.OnLinkPrefixLength), &mut mask)
                    };
                    // The mask comes back in network byte order in
                    // the low bytes of the ULONG.
                    let netmask = Ipv4Addr::from(mask.swap_bytes());
                    addr.push(InterfaceAddr::V4 {
                        ip,
                        broadcast: broadcast_of(ip),
                        netmask: Some(netmask),
                    });
                }
                Some(IpAddr::V6(ip)) => addr.push(InterfaceAddr::V6 { ip }),
                None => {}
            }
            unicast = entry.Next;
        }
        interfaces.push(Interface {
            name,
            addr,
            mac_addr,
            index,
            internal: current.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
        });
        adapter = current.Next;
    }
    Ok(interfaces)
}

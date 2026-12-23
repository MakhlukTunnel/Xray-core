//! Safe wrapper over `GetAdaptersAddresses` for the localdns system
//! resolver on Windows.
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

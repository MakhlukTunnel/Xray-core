/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/address.go in Xray-core.
 */

use super::Prefix;
use super::capsule::{AddressAssignCapsule, AddressRequestCapsule, AssignedAddress};
use crate::common::errors::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

pub fn rejected_ipv4_prefix() -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32)
}

pub fn rejected_ipv6_prefix() -> Prefix {
    Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128)
}

/// A peer's ADDRESS_REQUEST awaiting a response. The stream binding
/// (later increment) owns sending; `prepare_response` performs all of
/// Go's `AddressRequest.Respond` validation and capsule construction.
#[derive(Debug)]
pub struct AddressRequest {
    pub prefixes: Vec<Prefix>,
    requested: AddressRequestCapsule,
    responded: AtomicBool,
}

impl AddressRequest {
    pub fn new(requested: AddressRequestCapsule) -> Self {
        Self {
            prefixes: requested.prefixes.clone(),
            requested,
            responded: AtomicBool::new(false),
        }
    }

    /// Validate assignments like Go `Respond` and build the
    /// ADDRESS_ASSIGN capsule. `None` assignments reject the request
    /// (Go's zero `netip.Prefix`). Returns the capsule and whether the
    /// peer must be restricted to the assigned addresses (any
    /// non-rejected assignment). On send failure the caller must call
    /// `reset_responded`, mirroring Go.
    pub fn prepare_response(
        &self,
        assignments: &[Option<Prefix>],
        additional: &[Prefix],
    ) -> Result<(AddressAssignCapsule, bool)> {
        if assignments.len() != self.requested.request_ids.len() {
            return Err(Error::Message(format!(
                "connect-ip: expected {} address assignments, got {}",
                self.requested.request_ids.len(),
                assignments.len()
            )));
        }
        let mut capsule = AddressAssignCapsule {
            assigned_addresses: Vec::with_capacity(assignments.len() + additional.len()),
        };
        for (i, assignment) in assignments.iter().enumerate() {
            let prefix = match assignment {
                None => {
                    if self.requested.prefixes[i].is_ipv4() {
                        rejected_ipv4_prefix()
                    } else {
                        rejected_ipv6_prefix()
                    }
                }
                Some(p) => {
                    if !p.is_valid() || *p != p.masked() {
                        return Err(Error::Message(format!(
                            "connect-ip: invalid assigned prefix {i}: {p}"
                        )));
                    }
                    *p
                }
            };
            capsule.assigned_addresses.push(AssignedAddress {
                request_id: self.requested.request_ids[i],
                ip_prefix: prefix,
            });
        }
        for (i, p) in additional.iter().enumerate() {
            if !p.is_valid() || *p != p.masked() {
                return Err(Error::Message(format!(
                    "connect-ip: invalid additional prefix {i}: {p}"
                )));
            }
            capsule.assigned_addresses.push(AssignedAddress {
                request_id: super::capsule::AddressRequestId(0),
                ip_prefix: *p,
            });
        }
        if self
            .responded
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(Error::Message(
                "connect-ip: address request already answered".into(),
            ));
        }
        let restrict_peer = capsule.assigned_addresses.iter().any(|a| !a.rejected());
        Ok((capsule, restrict_peer))
    }

    pub fn reset_responded(&self) {
        self.responded.store(false, Ordering::SeqCst);
    }
}

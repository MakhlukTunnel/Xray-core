use super::Prefix;
use super::address::AddressRequest;
use super::capsule::{AddressRequestCapsule, AddressRequestId};

fn prefix(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn request() -> AddressRequest {
    AddressRequest::new(AddressRequestCapsule {
        request_ids: vec![AddressRequestId(1), AddressRequestId(2)],
        prefixes: vec![prefix("0.0.0.0/0"), prefix("::/0")],
    })
}

#[test]
fn test_address_request_respond() {
    let req = request();
    assert_eq!(req.prefixes.len(), 2);
    let (capsule, restrict) = req
        .prepare_response(
            &[Some(prefix("192.0.2.1/32")), None],
            &[prefix("198.51.100.0/24")],
        )
        .unwrap();
    assert!(restrict);
    assert_eq!(capsule.assigned_addresses.len(), 3);
    assert_eq!(
        capsule.assigned_addresses[0].ip_prefix,
        prefix("192.0.2.1/32")
    );
    // rejected IPv6 assignment uses ::/128
    assert!(capsule.assigned_addresses[1].rejected());
    assert_eq!(capsule.assigned_addresses[1].ip_prefix, prefix("::/128"));
    // additional assignments carry request ID 0
    assert_eq!(
        capsule.assigned_addresses[2].request_id,
        AddressRequestId(0)
    );
    // second answer is an error, until reset (send failure path)
    assert!(
        req.prepare_response(&[None, None], &[])
            .unwrap_err()
            .to_string()
            .contains("already answered")
    );
    req.reset_responded();
    let (capsule, restrict) = req.prepare_response(&[None, None], &[]).unwrap();
    assert!(!restrict);
    assert!(capsule.assigned_addresses.iter().all(|a| a.rejected()));
}

#[test]
fn test_address_request_respond_invalid() {
    let req = request();
    assert!(
        req.prepare_response(&[None], &[])
            .unwrap_err()
            .to_string()
            .contains("expected 2 address assignments, got 1")
    );
    // unmasked assigned prefix
    assert!(
        req.prepare_response(&[Some(prefix("192.0.2.1/24")), None], &[])
            .unwrap_err()
            .to_string()
            .contains("invalid assigned prefix 0")
    );
    // unmasked additional prefix
    assert!(
        req.prepare_response(&[None, None], &[prefix("2001:db8::1/32")])
            .unwrap_err()
            .to_string()
            .contains("invalid additional prefix 0")
    );
}

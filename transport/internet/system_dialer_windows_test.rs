//! Mirrors Go `transport/internet/system_dialer_windows_test.go`
//! `TestDialUDPBindFallback`: a UDP dial whose dual-stack socket cannot
//! be bound to both IP versions, as on an interface without one of
//! them, moves to a socket of the destination's version only, and
//! still fails when that one cannot be bound either. The fallback
//! decision is platform-independent, so the Go table runs on every
//! target with the Windows first attempt selected explicitly; the
//! real dual-stack socket attempt is wired in `system_dialer` under
//! `cfg!(target_os = "windows")` and is only exercised on Windows.
use super::system_dialer::{
    UdpBindKind, dial_udp_with_bind_fallback, is_bind_error, new_bind_error,
};
use crate::common::errors::Error;
use std::{cell::RefCell, net::IpAddr};

#[test]
fn dial_udp_bind_fallback() {
    for (dest, reject, tried, ok) in [
        ("127.0.0.1", vec![], vec!["dual"], true),
        ("127.0.0.1", vec!["dual"], vec!["dual", "udp4"], true),
        ("::1", vec!["dual"], vec!["dual", "udp6"], true),
        (
            "127.0.0.1",
            vec!["dual", "udp4"],
            vec!["dual", "udp4"],
            false,
        ),
    ] {
        let attempts = RefCell::new(Vec::new());
        let result = dial_udp_with_bind_fallback(
            true,
            dest.parse::<IpAddr>().unwrap(),
            UdpBindKind::Dual,
            |kind| {
                attempts.borrow_mut().push(kind.label());
                if reject.contains(&kind.label()) {
                    Err(new_bind_error(Error::Message(format!(
                        "cannot bind {}",
                        kind.label()
                    ))))
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result.is_ok(), ok, "{dest} rejecting {reject:?}");
        assert_eq!(*attempts.borrow(), tried, "{dest} rejecting {reject:?}");
    }
}

#[test]
fn dial_udp_bind_fallback_only_on_windows_bind_errors() {
    let dest: IpAddr = "127.0.0.1".parse().unwrap();
    // Go: `runtime.GOOS == "windows"` gates the retry, and the first
    // attempt elsewhere is already the destination's family socket.
    let attempts = RefCell::new(Vec::new());
    let result = dial_udp_with_bind_fallback(false, dest, UdpBindKind::Udp4, |kind| {
        attempts.borrow_mut().push(kind.label());
        Err::<(), _>(new_bind_error(Error::Message("cannot bind udp4".into())))
    });
    assert!(result.is_err());
    assert_eq!(*attempts.borrow(), ["udp4"]);

    // A non-bind failure of the dual-stack attempt is final even on
    // Windows: Go retries only when `errors.As` finds a `BindError`.
    let attempts = RefCell::new(Vec::new());
    let result = dial_udp_with_bind_fallback(true, dest, UdpBindKind::Dual, |kind| {
        attempts.borrow_mut().push(kind.label());
        Err::<(), _>(Error::Message("controller failed".into()))
    });
    assert!(result.is_err());
    assert_eq!(*attempts.borrow(), ["dual"]);

    // The marker survives the dialer-controller context wrapping, and
    // its text is Go's `BindError.Error()`.
    let wrapped = new_bind_error(Error::Message("cannot bind dual".into()))
        .context("transport/internet: failed to apply external controller");
    assert!(is_bind_error(&wrapped));
    assert_eq!(
        new_bind_error(Error::Message("cannot bind dual".into())).to_string(),
        "failed to bind to interface: cannot bind dual"
    );
    assert!(!is_bind_error(&Error::Message("cannot bind dual".into())));
}

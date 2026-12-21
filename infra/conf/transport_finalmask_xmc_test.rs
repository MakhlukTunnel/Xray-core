//! Go infra/conf/transport_finalmask_xmc_test.go covers XMC profile
//! builds; XMC (with Sudoku/XICMP) is excluded from xray-rs by project
//! decision (md/GOAL.md), so the counterpart asserts rejection at
//! config build instead of building the mask.
use super::transport_finalmask::build_mask;
use crate::common::errors::Error;

#[test]
fn xmc_sudoku_xicmp_are_excluded() {
    for (mask_type, tcp) in [
        ("xmc", true),
        ("sudoku", true),
        ("sudoku", false),
        ("xicmp", false),
    ] {
        let settings = serde_json::json!({"password": "test-password"});
        let err = build_mask(mask_type, Some(&settings), tcp).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{mask_type}: {err:?}");
        assert!(err.to_string().contains("excluded"), "{mask_type}: {err}");
    }
    // Unknown and wrong-network mask types fail like Go's loader.
    for (mask_type, tcp) in [("bogus", true), ("noise", true), ("fragment", false)] {
        let err = build_mask(mask_type, None, tcp).unwrap_err();
        assert!(
            err.to_string().contains("unknown config id"),
            "{mask_type}: {err}"
        );
    }
}

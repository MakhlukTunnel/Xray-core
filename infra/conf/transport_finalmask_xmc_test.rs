//! XMC/Sudoku/XICMP/TURN finalmask builds in core; client-only
//! build gates them out.
use super::transport_finalmask::build_mask;

#[test]
fn xmc_sudoku_xicmp_turn_build_in_core() {
    let xmc = serde_json::json!({
        "password": "test-password",
        "profiles": [{
            "username": "Steve",
            "uuid": "069a79f4-44e9-4726-a5be-fca90e38aaf5",
            "texturesValue": "dGV4dHVyZXM=",
            "texturesSignature": "c2ln"
        }]
    });
    let sudoku = serde_json::json!({"password": "test-password"});
    let xicmp = serde_json::json!({"dgram": true, "ips": ["127.0.0.1"]});
    let turn = serde_json::json!({"servers": [{
        "server": "turn:turn.example.com:3478",
        "username": "user",
        "password": "pass"
    }]});
    for (mask_type, settings, tcp) in [
        ("xmc", &xmc, true),
        ("sudoku", &sudoku, true),
        ("sudoku", &sudoku, false),
        ("xicmp", &xicmp, false),
        ("turn", &turn, false),
    ] {
        let result = build_mask(mask_type, Some(settings), tcp);
        #[cfg(not(feature = "client-only"))]
        assert!(result.is_ok(), "{mask_type}: {:?}", result.err());
        #[cfg(feature = "client-only")]
        {
            let err = result.unwrap_err();
            assert!(
                err.to_string().contains("client-only"),
                "{mask_type}: {err}"
            );
        }
    }
    // Unknown and wrong-network mask types fail like Go's loader.
    for (mask_type, tcp) in [
        ("bogus", true),
        ("noise", true),
        ("fragment", false),
        ("xicmp", true),
        ("xmc", false),
        ("turn", true),
    ] {
        let err = build_mask(mask_type, None, tcp).unwrap_err();
        assert!(
            err.to_string().contains("unknown config id")
                || err.to_string().contains("client-only"),
            "{mask_type}: {err}"
        );
    }
}

//! DO NOT EDIT. Regression test for app/geodata's luaGuardHeader,
//! mirroring Go common/lua/geodata_security_watchdog_test.go: the
//! guard header prepended to downloaded geodata assets must make the
//! file invalid Lua from the first byte, so a downloaded asset can
//! never be loaded as a script.

use super::lua::parse;

#[test]
fn geodata_lua_guard() {
    let error = parse(b"\x12\x01\x00function HandleRoute() end", "geodata")
        .expect_err("want Lua rejection at the first byte");
    // Go asserts parse.Error at line 1, column 1. The embedded Lua
    // parser reports the line but no column; line 1 plus naming the
    // guard byte itself (0x12 = char(18)) as the unexpected symbol
    // is the equivalent observable.
    assert_eq!(error.line, Some(1), "want rejection on line 1, got {error}");
    assert!(
        error.message.contains("unexpected symbol near 'char(18)'"),
        "want first-byte rejection, got {error}"
    );
    // Control: the same script without the guard header parses, so
    // the header is what gets rejected.
    parse(b"function HandleRoute() end", "geodata").expect("unguarded script parses");
}

/// Interop: the Go driver parses the same guarded source with
/// gopher-lua and prints its error position; Rust must reject on
/// the same line.
#[test]
#[ignore = "requires Go driver from testing/interop/lua_guard (XRAY_LUA_GUARD_GO)"]
fn geodata_lua_guard_go() {
    let driver = std::env::var("XRAY_LUA_GUARD_GO").expect("XRAY_LUA_GUARD_GO");
    let output = std::process::Command::new(driver)
        .output()
        .expect("run Go guard driver");
    assert!(
        output.status.success(),
        "driver failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut fields = stdout.split_whitespace();
    let go_line: usize = fields.next().unwrap().parse().unwrap();
    let go_column: usize = fields.next().unwrap().parse().unwrap();
    assert_eq!((go_line, go_column), (1, 1), "Go position: {stdout}");
    let error = parse(b"\x12\x01\x00function HandleRoute() end", "geodata").unwrap_err();
    assert_eq!(error.line, Some(go_line), "Rust line vs Go: {error}");
}

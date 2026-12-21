use super::utils::{NativeError, display, read_error, read_u32};
use crate::common::errors::Error;
use mlua::{Lua, Value};
#[test]
fn strict_number_and_native_error_conversion() {
    for n in [
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        -1.0,
        0.5,
        4294967296.0,
    ] {
        assert!(read_u32(Value::Number(n), "invalid").is_err());
    }
    assert_eq!(
        read_u32(Value::Number(4294967295.0), "invalid").unwrap(),
        u32::MAX
    );
    let l = Lua::new();
    let err = Value::UserData(
        l.create_userdata(NativeError(Error::Message("bad 0xABC".into())))
            .unwrap(),
    );
    assert_eq!(display(&err), "bad <address>");
    assert_eq!(read_error(err, "invalid").unwrap().to_string(), "bad 0xABC");
    assert!(read_error(Value::Nil, "invalid").is_none());
}

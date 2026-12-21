use crate::common::errors::Error;
use mlua::{UserData, Value};
use regex::Regex;
use std::sync::LazyLock;

pub struct NativeError(pub Error);
impl UserData for NativeError {
    fn add_methods<M: mlua::UserDataMethods<Self>>(m: &mut M) {
        m.add_meta_method(mlua::MetaMethod::ToString, |_, err, ()| {
            Ok(redact(&err.0.to_string()))
        });
    }
}
pub fn redact(text: &str) -> String {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| Regex::new("0[xX][0-9a-fA-F]+").unwrap());
    ADDRESS.replace_all(text, "<address>").into_owned()
}
pub fn display(v: &Value) -> String {
    match v {
        Value::Nil => "nil".into(),
        Value::String(s) => s.to_string_lossy(),
        Value::Integer(n) => n.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Boolean(b) => b.to_string(),
        Value::UserData(u) if let Ok(ip) = u.borrow::<super::luar::Ip>() => {
            ip.0.to_canonical().to_string()
        }
        Value::UserData(u) if let Ok(e) = u.borrow::<NativeError>() => redact(&e.0.to_string()),
        _ => "<opaque>".into(),
    }
}
pub fn read_error(v: Value, msg: &str) -> Option<Error> {
    match v {
        Value::Nil => None,
        Value::String(s) => Some(Error::Message(s.to_string_lossy())),
        Value::UserData(u) if let Ok(err) = u.borrow::<NativeError>() => Some(err.0.clone()),
        _ => Some(Error::Message(msg.into())),
    }
}
pub fn read_u32(v: Value, msg: &str) -> Result<u32, Error> {
    match v {
        Value::Integer(i) if let Ok(n) = u32::try_from(i) => Ok(n),
        Value::Number(n) if n.fract() == 0.0 && (0.0..=u32::MAX as f64).contains(&n) => {
            Ok(n as u32)
        }
        _ => Err(Error::Message(msg.into())),
    }
}

//! `xray.log` Lua module, mirroring Go `common/log/lua.go`: calls below
//! the registered handler severity return before formatting any argument,
//! the content is prefixed with the calling chunk's file name, and values
//! with a `__tostring` metamethod are rendered through it.
use super::{GeneralMessage, Severity, get_severity, record};
use mlua::{Function, Lua, MultiValue, Table, Value};

pub fn register(lua: &Lua, modules: &Table, name: &str) -> mlua::Result<()> {
    let log = lua.create_table()?;
    for (key, level) in [
        ("Debug", Severity::Debug),
        ("Info", Severity::Info),
        ("Warning", Severity::Warning),
        ("Error", Severity::Error),
    ] {
        // Go derives the prefix from the caller on every call; the
        // registered program name is only the fallback for a caller
        // without source information.
        let fallback = format!("{name}: ");
        log.set(
            key,
            lua.create_function(move |lua, args: MultiValue| {
                if get_severity().number() < level.number() {
                    return Ok(());
                }
                let mut text = caller_prefix(lua).unwrap_or_else(|| fallback.clone());
                for value in args {
                    text.push_str(&log_string(&value));
                }
                record(&GeneralMessage::new(level, text));
                Ok(())
            })?,
        )?;
    }
    modules.set("xray.log", log)
}

/// Go: `filepath.Base(strings.TrimPrefix(caller.Source, "@")) + ": "`.
/// A chunk loaded from a string keeps its source name (`<string>` in Go's
/// `DoString`, `=<string>` as an mlua chunk name).
fn caller_prefix(lua: &Lua) -> Option<String> {
    let source = lua.inspect_stack(1, |debug| {
        debug.source().source.map(|source| source.into_owned())
    })??;
    if source.is_empty() {
        return None;
    }
    let path = source
        .strip_prefix('@')
        .or_else(|| source.strip_prefix('='))
        .unwrap_or(&source);
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    (!base.is_empty()).then(|| format!("{base}: "))
}

/// Go `luaLogString`: native errors render as their message, values with
/// a `__tostring` metamethod render through it, everything else uses the
/// plain value rendering.
fn log_string(value: &Value) -> String {
    let rendered = crate::common::lua::utils::display(value);
    if rendered != "<opaque>" {
        return rendered;
    }
    let to_string = match value {
        Value::Table(table) => table
            .metatable()
            .and_then(|meta| meta.get::<Option<Function>>("__tostring").ok().flatten()),
        Value::UserData(userdata) => userdata
            .metatable()
            .ok()
            .and_then(|meta| meta.get::<Option<Function>>("__tostring").ok().flatten()),
        _ => None,
    };
    if let Some(to_string) = to_string
        && let Ok(text) = to_string.call::<String>(value.clone())
    {
        return text;
    }
    rendered
}

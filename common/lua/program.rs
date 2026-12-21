use super::utils::{display, redact};
use crate::common::{
    errors::{Error, Result},
    platform::filesystem::file::resolve_lua_file,
};
use mlua::{Function, Lua, StdLib, Table, Value, prelude::LuaChunkMode as ChunkMode};
use std::fs;

pub(crate) struct Program {
    bytecode: Vec<u8>,
    name: String,
    // TODO: Restore privileged signature authorization and re-enable the
    // related CLI entries, mirroring upstream common/lua/program.go. Until
    // then this is always false and every script runs sandboxed.
    #[allow(dead_code)]
    privileged: bool,
}
impl Program {
    pub fn compile(path: &str) -> Result<Self> {
        if path.starts_with("base64:") || path.starts_with("base64+gzip:") {
            return Err(Error::Config("currently unavailable".into()));
        }
        let path = resolve_lua_file(path)?;
        let source = fs::read(&path)?;
        // TODO: Restore privileged signature authorization here:
        // privileged = super::privileged::verify_privileged_signature(&source)?;
        // Only a chunk compiled here may be loaded as bytecode.
        let bytecode = super::lua::parse(&source, &format!("@{}", path.display()))
            .map_err(|error| Error::Message(error.message))?;
        Ok(Self {
            privileged: false,
            bytecode,
            name: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
        })
    }
    pub fn new_state(
        &self,
        register: impl FnOnce(&Lua, &Table) -> mlua::Result<()>,
        validate: impl FnOnce(&Lua) -> mlua::Result<()>,
    ) -> mlua::Result<Lua> {
        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::OS | StdLib::MATH,
            Default::default(),
        )?;
        let modules = sandbox(&lua)?;
        crate::common::log::lua::register(&lua, &modules, &self.name)?;
        crate::common::geodata::lua::register(&lua, &modules)?;
        register(&lua, &modules)?;
        lua.load(&self.bytecode)
            .set_mode(ChunkMode::Binary)
            .exec()?;
        validate(&lua)?;
        Ok(lua)
    }
}
pub fn lua_error(e: mlua::Error) -> Error {
    Error::Message(e.to_string())
}

fn sandbox(lua: &Lua) -> mlua::Result<Table> {
    let g = lua.globals();
    for name in [
        "dofile",
        "loadfile",
        "load",
        "loadstring",
        "getfenv",
        "setfenv",
        "getmetatable",
        "setmetatable",
        "rawget",
        "rawset",
        "collectgarbage",
        "module",
        "newproxy",
        "print",
        "_printregs",
        "package",
        "coroutine",
    ] {
        g.raw_set(name, Value::Nil)?;
    }
    let os = g.get::<Table>("os")?;
    let times = lua.create_table()?;
    for key in ["date", "difftime", "time", "clock"] {
        times.set(key, os.get::<Function>(key)?)?;
    }
    g.set("os", times)?;
    g.get::<Table>("math")?.set("randomseed", Value::Nil)?;
    g.get::<Table>("string")?.set("dump", Value::Nil)?;
    g.set(
        "tostring",
        lua.create_function(|_, v: Value| Ok(display(&v)))?,
    )?;
    // The module map is private to this state. There is no disk loader.
    let modules = lua.create_table()?;
    for key in ["_G", "os", "string", "math", "table"] {
        modules.set(key, g.get::<Table>(key)?)?;
    }
    let registry = modules.clone();
    g.set(
        "require",
        lua.create_function(move |_, key: String| {
            registry
                .get::<Option<Table>>(key.as_str())?
                .ok_or_else(|| mlua::Error::runtime(format!("no preloaded module: {key}")))
        })?,
    )?;
    let wrap=lua.load(r#"
        local redact, check = ...
        local pc, xp, fmt, str, select, unpack, kind = pcall, xpcall, string.format, tostring, select, unpack, type
        local function finish(ok, ...)
            check()
            if ok then return ok, ... end
            return false, redact((...))
        end
        function pcall(...) return finish(pc(...)) end
        function xpcall(fn, handler)
            return finish(xp(fn, function(err) return handler(redact(err)) end))
        end
        function string.format(pattern, ...)
            local args, n = {...}, select('#', ...)
            for i=1,n do
                local ty=kind(args[i])
                if ty~='number' and ty~='string' and ty~='boolean' then args[i]=str(args[i]) end
            end
            return fmt(pattern, unpack(args,1,n))
        end
    "#).into_function()?;
    let scrub = lua.create_function(|l, v: Value| match v {
        Value::String(s) => Ok(Value::String(
            l.create_string(redact(&s.to_string_lossy()))?,
        )),
        Value::Error(e) => Ok(Value::String(l.create_string(redact(&e.to_string()))?)),
        other => Ok(other),
    })?;
    wrap.call::<()>((scrub, lua.create_function(|l, ()| super::pool::check(l))?))?;
    Ok(modules)
}

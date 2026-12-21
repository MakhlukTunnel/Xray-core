//! Port of Go `transport/internet/finalmask/noise/script.go`: one
//! pooled Lua state set per Config, HandleNoise(plan, address) hook.
use super::config_pb::Config;
use super::lua::{NoisePlan, lua_plan, register, register_plan};
use crate::common::{
    errors::{Error, Result},
    lua::{
        pool::{Context, Pool},
        program::{Program, lua_error},
        utils::read_error,
    },
};
use mlua::{Lua, Value};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

const SCRIPT_EXECUTION_TIMEOUT: Duration = Duration::from_secs(1);
const SCRIPT_INIT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptPacket {
    pub packet: Vec<u8>,
    pub delay: Duration,
}

pub struct ScriptEngine {
    pool: Pool,
}

// TODO: close the pool of a mask whose inbound or outbound the API
// removed (same TODO as Go script.go).
static SCRIPTS: LazyLock<Mutex<HashMap<usize, (String, Arc<ScriptEngine>)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

impl Config {
    /// The shared script engine for this exact Config, mirroring Go
    /// `(*Config).engine` keyed by the config pointer.
    pub(crate) fn engine(self: &Arc<Self>) -> Result<Arc<ScriptEngine>> {
        let key = Arc::as_ptr(self) as usize;
        let mut scripts = SCRIPTS.lock().unwrap();
        // The script path guards against a freed config's address
        // being reused by an unrelated config.
        if let Some((script, engine)) = scripts.get(&key)
            && *script == self.script
        {
            return Ok(engine.clone());
        }
        let engine = Arc::new(new_script_engine(&self.script)?);
        scripts.insert(key, (self.script.clone(), engine.clone()));
        Ok(engine)
    }
}

pub(crate) fn new_script_engine(script: &str) -> Result<ScriptEngine> {
    let program = Arc::new(Program::compile(script)?);
    let pool = Pool::new(SCRIPT_EXECUTION_TIMEOUT, move |cancel| {
        let ctx = Context {
            cancel,
            deadline: Instant::now() + SCRIPT_INIT_TIMEOUT,
        };
        let state = program.new_state(
            |lua, modules| {
                ctx.install(lua)?;
                register(lua, modules)?;
                register_plan(lua)
            },
            |lua| match lua.globals().get::<Value>("HandleNoise")? {
                Value::Function(_) => Ok(()),
                _ => Err(mlua::Error::runtime(
                    "noise script must define HandleNoise(...)",
                )),
            },
        )?;
        Context::clear(&state);
        Ok(state)
    })
    .map_err(lua_error)?;
    Ok(ScriptEngine { pool })
}

impl ScriptEngine {
    /// Run HandleNoise for one peer. A reported error (returned string
    /// or native error) drops the queued packets but keeps the state,
    /// exactly like Go; an exception drops the state via the pool.
    pub fn packets(&self, addr: &str, into: Vec<ScriptPacket>) -> Result<Vec<ScriptPacket>> {
        let (packets, reported) = self
            .pool
            .with_state(|lua| {
                call_hook(lua, addr, into).map_err(|e| mlua::Error::runtime(e.to_string()))
            })
            .map_err(lua_error)?;
        match reported {
            Some(err) => Err(err),
            None => Ok(packets),
        }
    }
}

fn call_hook(
    lua: &Lua,
    addr: &str,
    into: Vec<ScriptPacket>,
) -> Result<(Vec<ScriptPacket>, Option<Error>)> {
    let data = lua_plan(lua)?;
    let hook = lua
        .globals()
        .get::<Value>("HandleNoise")
        .map_err(lua_error)?;
    let Value::Function(hook) = hook else {
        return Err(Error::Message(
            "noise script must define HandleNoise(...)".into(),
        ));
    };
    {
        let mut plan = data.borrow_mut::<NoisePlan>().map_err(lua_error)?;
        plan.packets = into;
        plan.packets.clear();
        plan.bytes = 0;
        plan.open = true;
    }
    let result = hook.call::<Value>((data.clone(), addr.to_string()));
    let mut plan = data.borrow_mut::<NoisePlan>().map_err(lua_error)?;
    plan.open = false;
    match result {
        Ok(value) => {
            let reported = read_error(value, "noise script error must be an error or a string");
            Ok((std::mem::take(&mut plan.packets), reported))
        }
        Err(e) => {
            plan.packets.clear();
            Err(lua_error(e))
        }
    }
}

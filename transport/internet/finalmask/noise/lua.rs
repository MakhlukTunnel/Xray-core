//! Port of Go `transport/internet/finalmask/noise/lua.go`: the
//! `xray.finalmask.noise` Lua module (Random/RandomBetween) and the
//! per-state plan userdata HandleNoise fills with packets.
use super::script::ScriptPacket;
use crate::common::{crypto::rand_between, errors::Error};
use mlua::{AnyUserData, Lua, MultiValue, Table, UserData, UserDataMethods, Value};
use rand::RngCore;
use std::time::Duration;

pub(crate) const VALUE_LIMIT: f64 = 65535.0;
pub(crate) const PACKET_LIMIT: usize = 64;

#[derive(Default)]
pub(crate) struct NoisePlan {
    pub packets: Vec<ScriptPacket>,
    pub bytes: usize,
    pub open: bool,
}

impl NoisePlan {
    fn check(&self, size: usize) -> mlua::Result<()> {
        if !self.open {
            return Err(mlua::Error::runtime(
                "the plan only takes packets while HandleNoise runs",
            ));
        }
        if self.packets.len() >= PACKET_LIMIT {
            return Err(mlua::Error::runtime(format!(
                "the plan takes at most {PACKET_LIMIT} packets per call"
            )));
        }
        if self.bytes + size > VALUE_LIMIT as usize {
            return Err(mlua::Error::runtime(format!(
                "the plan takes at most {} bytes of noise per call",
                VALUE_LIMIT as i64
            )));
        }
        Ok(())
    }
}

fn plan_delay(value: Option<&Value>) -> mlua::Result<Duration> {
    match value {
        None | Some(Value::Nil) => Ok(Duration::ZERO),
        Some(Value::Integer(n)) => {
            let n = *n as f64;
            if !(0.0..=VALUE_LIMIT).contains(&n) {
                return Err(mlua::Error::runtime(format!(
                    "the delay must be 0 to {} milliseconds",
                    VALUE_LIMIT as i64
                )));
            }
            Ok(Duration::from_millis(n as u64))
        }
        Some(Value::Number(n)) => {
            if !(*n >= 0.0 && *n <= VALUE_LIMIT) {
                return Err(mlua::Error::runtime(format!(
                    "the delay must be 0 to {} milliseconds",
                    VALUE_LIMIT as i64
                )));
            }
            Ok(Duration::from_millis(*n as u64))
        }
        Some(_) => Err(mlua::Error::runtime(
            "the delay must be a number of milliseconds",
        )),
    }
}

fn check_number(value: Option<&Value>, what: &str) -> mlua::Result<f64> {
    match value {
        Some(Value::Integer(n)) => Ok(*n as f64),
        Some(Value::Number(n)) => Ok(*n),
        _ => Err(mlua::Error::runtime(format!(
            "bad argument to '{what}' (number expected)"
        ))),
    }
}

impl UserData for NoisePlan {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method_mut("Add", |_, plan, args: MultiValue| {
            let args: Vec<Value> = args.into_iter().collect();
            let packet = match args.first() {
                Some(Value::String(s)) => s.as_bytes().to_vec(),
                _ => {
                    return Err(mlua::Error::runtime("Add requires a packet string"));
                }
            };
            plan.check(packet.len())?;
            let delay = plan_delay(args.get(1))?;
            plan.bytes += packet.len();
            plan.packets.push(ScriptPacket { packet, delay });
            Ok(())
        });
        m.add_method_mut("AddRandom", |_, plan, args: MultiValue| {
            let args: Vec<Value> = args.into_iter().collect();
            let size = check_number(args.first(), "AddRandom")?;
            if !(0.0..=VALUE_LIMIT).contains(&size) {
                return Err(mlua::Error::runtime(format!(
                    "AddRandom requires a size of 0 to {}",
                    VALUE_LIMIT as i64
                )));
            }
            let size = size as usize;
            plan.check(size)?;
            let mut packet = vec![0u8; size];
            rand::thread_rng().fill_bytes(&mut packet);
            let delay = plan_delay(args.get(1))?;
            plan.bytes += size;
            plan.packets.push(ScriptPacket { packet, delay });
            Ok(())
        });
    }
}

/// Register the `xray.finalmask.noise` module, mirroring Go RegisterLua.
pub(crate) fn register(lua: &Lua, modules: &Table) -> mlua::Result<()> {
    let module = lua.create_table()?;
    module.set(
        "Random",
        lua.create_function(|lua, args: MultiValue| {
            let args: Vec<Value> = args.into_iter().collect();
            let size = check_number(args.first(), "Random")?;
            if !(0.0..=VALUE_LIMIT).contains(&size) {
                return Err(mlua::Error::runtime(format!(
                    "noise.Random requires a size of 0 to {}",
                    VALUE_LIMIT as i64
                )));
            }
            let mut buf = vec![0u8; size as usize];
            rand::thread_rng().fill_bytes(&mut buf);
            lua.create_string(&buf)
        })?,
    )?;
    module.set(
        "RandomBetween",
        lua.create_function(|_, args: MultiValue| {
            let args: Vec<Value> = args.into_iter().collect();
            let from = check_number(args.first(), "RandomBetween")?;
            let to = check_number(args.get(1), "RandomBetween")?;
            if !(from >= 0.0 && from <= to && to <= VALUE_LIMIT) {
                return Err(mlua::Error::runtime(format!(
                    "noise.RandomBetween requires 0 <= from <= to <= {}",
                    VALUE_LIMIT as i64
                )));
            }
            Ok(rand_between(from as i64, to as i64 + 1) as f64)
        })?,
    )?;
    modules.set("xray.finalmask.noise", module)
}

/// Create this state's plan userdata, mirroring Go registerPlan (the
/// plan lives in the registry under a private key there; app data here).
pub(crate) fn register_plan(lua: &Lua) -> mlua::Result<()> {
    let data = lua.create_userdata(NoisePlan::default())?;
    lua.set_app_data(data);
    Ok(())
}

pub(crate) fn lua_plan(lua: &Lua) -> Result<AnyUserData, Error> {
    lua.app_data_ref::<AnyUserData>()
        .map(|data| data.clone())
        .ok_or_else(|| Error::Message("noise script has no plan".into()))
}

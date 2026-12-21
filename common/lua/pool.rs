//! Exclusive script states. Only successful calls return a state to the idle list.
use mlua::{HookTriggers, Lua, VmState};
use std::{
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const MAX_IDLE: usize = 16;
#[derive(Clone)]
pub struct Context {
    pub cancel: CancellationToken,
    pub deadline: Instant,
}
impl Context {
    pub fn install(&self, lua: &Lua) -> mlua::Result<()> {
        lua.set_app_data(self.clone());
        lua.set_hook(HookTriggers::new().every_nth_instruction(1024), |l, _| {
            check(l)?;
            Ok(VmState::Continue)
        })?;
        check(lua)
    }
    pub fn clear(lua: &Lua) {
        lua.remove_hook();
        lua.remove_app_data::<Self>();
    }
}
pub fn check(lua: &Lua) -> mlua::Result<()> {
    if let Some(ctx) = lua.app_data_ref::<Context>() {
        if ctx.cancel.is_cancelled() {
            return Err(mlua::Error::runtime("context canceled"));
        }
        if Instant::now() >= ctx.deadline {
            return Err(mlua::Error::runtime("context deadline exceeded"));
        }
    }
    Ok(())
}
#[derive(Default)]
struct States {
    idle: Vec<Lua>,
    active: usize,
}

pub struct Pool {
    states: Mutex<States>,
    drained: Condvar,
    cancel: CancellationToken,
    timeout: Duration,
    factory: Box<dyn Fn(CancellationToken) -> mlua::Result<Lua> + Send + Sync>,
}
struct Borrowed<'a>(&'a Pool);
impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        let mut states = self.0.states.lock().unwrap();
        states.active -= 1;
        if states.active == 0 {
            self.0.drained.notify_all();
        }
    }
}
impl Pool {
    pub fn new(
        timeout: Duration,
        factory: impl Fn(CancellationToken) -> mlua::Result<Lua> + Send + Sync + 'static,
    ) -> mlua::Result<Self> {
        if timeout.is_zero() {
            return Err(mlua::Error::runtime("Lua pool timeout must be positive"));
        }
        let cancel = CancellationToken::new();
        let first = factory(cancel.clone())?;
        Ok(Self {
            states: Mutex::new(States {
                idle: vec![first],
                active: 0,
            }),
            drained: Condvar::new(),
            cancel,
            timeout,
            factory: Box::new(factory),
        })
    }
    pub fn with_state<T>(&self, work: impl FnOnce(&Lua) -> mlua::Result<T>) -> mlua::Result<T> {
        let mut states = self.states.lock().unwrap();
        if self.cancel.is_cancelled() {
            return Err(mlua::Error::runtime("Lua pool is closed"));
        }
        states.active += 1;
        let idle = states.idle.pop();
        drop(states);
        let _guard = Borrowed(self);
        let lua = match idle {
            Some(state) => state,
            None => (self.factory)(self.cancel.clone())?,
        };
        Context {
            cancel: self.cancel.clone(),
            deadline: Instant::now() + self.timeout,
        }
        .install(&lua)?;
        let result = work(&lua)?;
        check(&lua)?;
        Context::clear(&lua);
        let mut states = self.states.lock().unwrap();
        if !self.cancel.is_cancelled() && states.idle.len() < MAX_IDLE {
            states.idle.push(lua);
        }
        Ok(result)
    }
    pub fn close(&self) {
        self.cancel.cancel();
        let mut states = self.states.lock().unwrap();
        states.idle.clear();
        while states.active != 0 {
            states = self.drained.wait(states).unwrap();
        }
    }
}

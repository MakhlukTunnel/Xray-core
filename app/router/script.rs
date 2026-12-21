//! Routing script engine, mirroring `app/router/script.go` in the official
//! baseline: compile at configuration time, start the state pool at router
//! start, and let `HandleRoute` decide every route while configured.
use super::lua::{self, BalancerLookup, RouteSnapshot};
use crate::{
    app::dns::DnsClient,
    common::{
        errors::{Error, Result, log_info},
        lua::{
            pool::{Context, Pool},
            program::{Program, lua_error},
        },
    },
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(6);

pub(super) struct ScriptEngine {
    program: Arc<Program>,
    dns: Arc<DnsClient>,
    balancers: BalancerLookup,
    pool: Mutex<Option<Arc<Pool>>>,
}

impl ScriptEngine {
    pub fn new(path: &str, dns: Option<Arc<DnsClient>>, balancers: BalancerLookup) -> Result<Self> {
        let program =
            Program::compile(path).map_err(|e| e.context("failed to prepare routing script"))?;
        Ok(Self {
            program: Arc::new(program),
            // Without a configured client the local resolver backs
            // xray.dns, as in Go's localdns fallback.
            dns: dns.unwrap_or_else(|| Arc::new(DnsClient::new())),
            balancers,
            pool: Mutex::default(),
        })
    }

    pub fn start(&self) -> Result<()> {
        let mut current = self.pool.lock().unwrap();
        if current.is_some() {
            return Ok(());
        }
        let program = self.program.clone();
        let dns = self.dns.clone();
        let balancers = self.balancers.clone();
        let pool = Pool::new(TIMEOUT, move |cancel| {
            let ctx = Context {
                cancel,
                deadline: Instant::now() + TIMEOUT * 20,
            };
            let balancers = balancers.clone();
            let dns = dns.clone();
            let state = program.new_state(
                |l, modules| {
                    ctx.install(l)?;
                    lua::register(l, modules, balancers)?;
                    crate::app::dns::lua::register_client(l, modules, dns)?;
                    Ok(())
                },
                |l| lua::handler(l).map(drop),
            )?;
            Context::clear(&state);
            Ok(state)
        })
        .map_err(|e| lua_error(e).context("failed to initialize routing script"))?;
        *current = Some(Arc::new(pool));
        log_info("routing script initialized");
        Ok(())
    }

    pub fn close(&self) {
        if let Some(pool) = self.pool.lock().unwrap().take() {
            pool.close();
        }
    }

    fn pool(&self) -> Result<Arc<Pool>> {
        self.pool
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| Error::Message("Lua pool is closed".into()))
    }

    /// Synchronous pick on the current thread. Result validation errors
    /// preserve the state; only execution errors discard it, as in Go.
    pub fn pick_route(&self, snapshot: &RouteSnapshot) -> Result<(String, String)> {
        let pool = self.pool()?;
        let (outbound, rule) = pool
            .with_state(|l| {
                let values = lua::call_route(l, snapshot)?;
                Ok(lua::read_route_result(values))
            })
            .map_err(lua_error)??;
        if outbound.is_empty() {
            return Err(Error::Message(format!(
                "common: {}",
                crate::common::common::ERR_NO_CLUE
            )));
        }
        Ok((outbound, rule))
    }

    /// Pick from a synchronous caller that may run on an async worker: the
    /// script (and any `dns.Query` inside it) executes on a dedicated
    /// thread, mirroring Go blocking the calling goroutine.
    pub fn pick_route_blocking(
        self: &Arc<Self>,
        snapshot: RouteSnapshot,
    ) -> Result<(String, String)> {
        if tokio::runtime::Handle::try_current().is_err() {
            return self.pick_route(&snapshot);
        }
        let engine = self.clone();
        std::thread::spawn(move || engine.pick_route(&snapshot))
            .join()
            .map_err(|_| Error::Other("routing script thread panicked".into()))?
    }

    pub async fn pick_route_async(
        self: &Arc<Self>,
        snapshot: RouteSnapshot,
    ) -> Result<(String, String)> {
        let engine = self.clone();
        tokio::task::spawn_blocking(move || engine.pick_route(&snapshot))
            .await
            .map_err(|e| Error::Other(e.to_string()))?
    }
}

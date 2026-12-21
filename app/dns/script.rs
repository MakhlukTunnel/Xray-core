use super::{QueryStrategy, dns::ServerEntry, lua};
use crate::{
    common::{
        errors::{Error, Result, log_info},
        lua::{
            pool::{Context, Pool},
            program::{Program, lua_error},
        },
    },
    features::dns::IPOption,
};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
const TIMEOUT: Duration = Duration::from_secs(6);

pub(super) struct ScriptEngine {
    program: Arc<Program>,
    ids: Vec<String>,
    pool: Mutex<Option<Arc<Pool>>>,
}
impl ScriptEngine {
    pub fn new(path: &str, ids: Vec<String>) -> Result<Self> {
        let program =
            Program::compile(path).map_err(|e| e.context("failed to prepare DNS script"))?;
        Ok(Self {
            program: Arc::new(program),
            ids,
            pool: Mutex::default(),
        })
    }
    pub fn start(&self, entries: &[Arc<ServerEntry>], strategy: QueryStrategy) -> Result<()> {
        let mut current = self.pool.lock().unwrap();
        if current.is_some() {
            return Ok(());
        }
        let program = self.program.clone();
        let servers = self
            .ids
            .iter()
            .cloned()
            .zip(entries.iter().cloned())
            .collect::<Vec<_>>();
        let pool = Pool::new(TIMEOUT, move |cancel| {
            let ctx = Context {
                cancel,
                deadline: Instant::now() + TIMEOUT * 20,
            };
            let state = program.new_state(
                |l, modules| {
                    ctx.install(l)?;
                    lua::register(l, modules, &servers, strategy)
                },
                |l| lua::handler(l).map(drop),
            )?;
            Context::clear(&state);
            Ok(state)
        })
        .map_err(|e| lua_error(e).context("failed to initialize DNS script"))?;
        *current = Some(Arc::new(pool));
        log_info("DNS script initialized");
        Ok(())
    }
    pub fn close(&self) {
        if let Some(pool) = self.pool.lock().unwrap().take() {
            pool.close();
        }
    }
    pub async fn query(&self, domain: &str, option: IPOption) -> Result<(Vec<IpAddr>, u32)> {
        let pool = self
            .pool
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| Error::Message("Lua pool is closed".into()))?;
        let domain = domain.to_lowercase();
        tokio::task::spawn_blocking(move || {
            // Result validation errors preserve state. Only execution errors discard it.
            pool.with_state(|l| {
                let values = lua::handler(l)?.call((
                    domain,
                    option.ipv4_enable,
                    option.ipv6_enable,
                    option.fake_enable,
                ))?;
                Ok(lua::read_query_result(values))
            })
            .map_err(lua_error)?
        })
        .await
        .map_err(|e| Error::Other(e.to_string()))?
    }
}

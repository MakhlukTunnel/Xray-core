//! Lua bindings for routing scripts, mirroring `app/router/lua.go` in the
//! official baseline. The routing context is snapshotted per call: unlike
//! Go's live interface value, a context saved by a script does not observe
//! later mutations of the original session.
use crate::{
    common::{
        errors::{Error, Result},
        lua::{
            luar::Ips,
            utils::{NativeError, read_error},
        },
    },
    features::routing::RoutingContext,
};
use mlua::{Function, Lua, Table, UserData, UserDataMethods, Value};
use std::{collections::HashMap, net::IpAddr, sync::Arc};

/// Balancer lookup supplied by the router: `None` means the balancer tag is
/// unknown, `Some(None)` means the balancer produced an empty tag.
pub(super) type BalancerLookup = Arc<dyn Fn(&str) -> Option<Option<String>> + Send + Sync>;

#[derive(Clone, Default)]
pub(super) struct RouteSnapshot {
    pub inbound_tag: String,
    pub source_ips: Vec<IpAddr>,
    pub source_port: u16,
    pub target_ips: Vec<IpAddr>,
    pub target_port: u16,
    pub original_target: Option<(IpAddr, u16)>,
    pub local_ips: Vec<IpAddr>,
    pub local_port: u16,
    pub target_domain: String,
    pub network_value: i32,
    pub protocol: String,
    pub user: String,
    pub vless_route: u16,
    pub skip_dns_resolve: bool,
    pub attributes: HashMap<String, String>,
}

impl RouteSnapshot {
    pub fn from_context(ctx: &dyn RoutingContext) -> Self {
        Self {
            inbound_tag: ctx.get_inbound_tag().to_owned(),
            source_ips: ctx.get_source_ips(),
            source_port: ctx.get_source_port(),
            target_ips: ctx.get_target_ips(),
            target_port: ctx.get_target_port(),
            original_target: ctx.get_original_target(),
            local_ips: ctx.get_local_ips(),
            local_port: ctx.get_local_port(),
            target_domain: ctx.get_target_domain().unwrap_or_default().to_owned(),
            network_value: ctx.get_network_value(),
            protocol: ctx.get_protocol().unwrap_or_default().to_owned(),
            user: ctx.get_user().unwrap_or_default().to_owned(),
            vless_route: ctx.get_vless_route(),
            skip_dns_resolve: ctx.get_skip_dns_resolve(),
            attributes: ctx.get_attributes().clone(),
        }
    }
}

struct LuaContext(RouteSnapshot);
struct LuaAttributes(HashMap<String, String>);

impl UserData for LuaAttributes {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        // Read-only index access, like the Go metatable: missing keys are
        // nil and assignment raises an error.
        m.add_meta_method(mlua::MetaMethod::Index, |_, attrs, key: String| {
            Ok(attrs.0.get(&key).cloned())
        });
        m.add_meta_function(
            mlua::MetaMethod::NewIndex,
            |_, _: mlua::MultiValue| -> mlua::Result<()> {
                Err(mlua::Error::runtime("attributes are read-only"))
            },
        );
    }
}

impl UserData for LuaContext {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("GetSourceIPs", |_, ctx, ()| {
            Ok(Ips(ctx.0.source_ips.clone()))
        });
        m.add_method("GetTargetIPs", |_, ctx, ()| {
            Ok(Ips(ctx.0.target_ips.clone()))
        });
        m.add_method("GetLocalIPs", |_, ctx, ()| Ok(Ips(ctx.0.local_ips.clone())));
        m.add_method("GetAttributes", |_, ctx, ()| {
            Ok(LuaAttributes(ctx.0.attributes.clone()))
        });
    }
}

fn current_goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Register the `xray.router` module. `xray.geodata` and `xray.log` are
/// registered by the shared Lua program foundation, as in Go where the
/// script engine registers all four modules.
pub(super) fn register(lua: &Lua, modules: &Table, balancers: BalancerLookup) -> mlua::Result<()> {
    let module = lua.create_table()?;
    module.set("NetworkUnknown", 0)?;
    module.set("NetworkTCP", 2)?;
    module.set("NetworkUDP", 3)?;
    module.set("NetworkUNIX", 4)?;
    module.set("LocalOS", current_goos())?;
    module.set(
        "PickOutbound",
        lua.create_function(move |_, tag: Value| {
            let Value::String(tag) = tag else {
                return Err(mlua::Error::runtime("balancer tag must be a string"));
            };
            let tag = tag.to_string_lossy();
            Ok(match balancers(&tag) {
                None => (
                    None,
                    Some(NativeError(Error::Message(format!(
                        "balancer {tag} not found"
                    )))),
                ),
                Some(Some(outbound)) => (Some(outbound), None),
                Some(None) => (
                    Some(String::new()),
                    Some(NativeError(Error::Message(
                        "balancing strategy returns empty tag".into(),
                    ))),
                ),
            })
        })?,
    )?;
    module.set(
        "FindProcess",
        lua.create_function(|_, ctx: mlua::AnyUserData| {
            let snapshot = ctx.borrow::<LuaContext>()?.0.clone();
            Ok(
                match find_process(&snapshot, &crate::common::net::find_process::find_process) {
                    Ok((pid, name, path)) => (pid, name, path, None),
                    Err(err) => (0, String::new(), String::new(), Some(NativeError(err))),
                },
            )
        })?,
    )?;
    modules.set("xray.router", module)
}

pub(super) fn handler(lua: &Lua) -> mlua::Result<Function> {
    lua.globals()
        .get::<Function>("HandleRoute")
        .map_err(|_| mlua::Error::runtime("routing script must define HandleRoute(...)"))
}

/// Run `HandleRoute` with the same argument list as Go's `callLuaRoute`.
pub(super) fn call_route(
    lua: &Lua,
    snapshot: &RouteSnapshot,
) -> mlua::Result<(Value, Value, Value)> {
    handler(lua)?.call((
        LuaContext(snapshot.clone()),
        snapshot.inbound_tag.clone(),
        snapshot.source_port,
        snapshot.target_port,
        snapshot.local_port,
        snapshot.target_domain.to_lowercase(),
        snapshot.network_value,
        snapshot.protocol.clone(),
        snapshot.user.clone(),
        snapshot.vless_route,
        snapshot.skip_dns_resolve,
    ))
}

fn read_optional_string(value: Value, message: &str) -> Result<String> {
    match value {
        Value::Nil => Ok(String::new()),
        Value::String(s) => Ok(s.to_string_lossy()),
        _ => Err(Error::Message(message.into())),
    }
}

/// Read `(outboundTag, ruleTag, err)` exactly like Go's
/// `readLuaRouteResult`: an error wins over invalid tags, and a nil/empty
/// outbound tag ignores the rule tag.
pub(super) fn read_route_result(
    (outbound, rule, err): (Value, Value, Value),
) -> Result<(String, String)> {
    if let Some(err) = read_error(err, "routing script error must be an error or string") {
        return Err(err);
    }
    let outbound = read_optional_string(
        outbound,
        "routing script outboundTag must be a string or nil",
    )?;
    if outbound.is_empty() {
        return Ok((String::new(), String::new()));
    }
    let rule = read_optional_string(rule, "routing script ruleTag must be a string")?;
    Ok((outbound, rule))
}

pub(super) type ProcessFinderFn =
    dyn Fn(&str, &str, u16, &str, u16) -> Result<(u32, String, String)>;

/// Mirror of Go's `findProcess` argument derivation.
pub(super) fn find_process(
    snapshot: &RouteSnapshot,
    finder: &ProcessFinderFn,
) -> Result<(u32, String, String)> {
    let Some(source) = snapshot.source_ips.first() else {
        return Err(Error::Message("process lookup requires a source IP".into()));
    };
    let network = match snapshot.network_value {
        2 => "tcp",
        3 => "udp",
        _ => {
            return Err(Error::Message("process lookup requires TCP or UDP".into()));
        }
    };
    // Go #7623: process lookup uses the original target, not resolved IPs.
    let (target_ip, target_port) = match snapshot.original_target {
        Some((ip, port)) => (ip.to_string(), port),
        None => (String::new(), 0),
    };
    finder(
        network,
        &source.to_string(),
        snapshot.source_port,
        &target_ip,
        target_port,
    )
}

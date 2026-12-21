use super::{DnsClient, QueryStrategy, dns::ServerEntry};
use crate::{
    common::{
        errors::{Error, Result},
        lua::{
            luar::Ips,
            pool::Context,
            utils::{NativeError, read_error, read_u32},
        },
    },
    features::dns::IPOption,
};
use mlua::{Function, Lua, Table, Value};
use std::{future::Future, net::IpAddr, sync::Arc};

type QueryAnswer = (Option<Ips>, u32, Option<NativeError>);

fn parse_query_args(
    domain: Value,
    v4: Value,
    v6: Value,
    fake: Value,
    prefix: &str,
) -> mlua::Result<(String, IPOption)> {
    let Value::String(domain) = domain else {
        return Err(mlua::Error::runtime(format!("{prefix} requires a domain")));
    };
    let (Value::Boolean(ipv4_enable), Value::Boolean(ipv6_enable), Value::Boolean(fake_enable)) =
        (v4, v6, fake)
    else {
        return Err(mlua::Error::runtime(format!(
            "{prefix} requires boolean flags"
        )));
    };
    Ok((
        domain.to_string_lossy(),
        IPOption {
            ipv4_enable,
            ipv6_enable,
            fake_enable,
        },
    ))
}

fn active_context(lua: &Lua) -> mlua::Result<Context> {
    lua.app_data_ref::<Context>()
        .map(|c| c.clone())
        .ok_or_else(|| mlua::Error::runtime("server:Query requires an active DNS query"))
}

/// Run a DNS future on the captured runtime (or a fresh one when the script
/// state was created outside a runtime). Script pool threads are never
/// async workers, so blocking here cannot deadlock the runtime.
fn block_on_query(
    handle: &Option<tokio::runtime::Handle>,
    ctx: Context,
    query: impl Future<Output = Result<(Vec<IpAddr>, u32)>>,
) -> Result<(Vec<IpAddr>, u32)> {
    let query = async move {
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => Err(Error::Message("context canceled".into())),
            _ = tokio::time::sleep_until(ctx.deadline.into()) => Err(Error::Timeout),
            result = query => result,
        }
    };
    match handle {
        Some(handle) => handle.block_on(query),
        None => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| Error::Other(err.to_string()))?
            .block_on(query),
    }
}

fn answer(result: Result<(Vec<IpAddr>, u32)>) -> QueryAnswer {
    match result {
        Ok((ips, ttl)) => (Some(Ips(ips)), ttl, None),
        Err(err) => (None, 0, Some(NativeError(err))),
    }
}

fn servers_table(
    lua: &Lua,
    servers: &[(String, Arc<ServerEntry>)],
    strategy: QueryStrategy,
    handle: &Option<tokio::runtime::Handle>,
) -> mlua::Result<Table> {
    let list = lua.create_table()?;
    for (index, (id, entry)) in servers.iter().enumerate() {
        let entry = entry.clone();
        let handle = handle.clone();
        let server = lua.create_table()?;
        server.set("ID", id.as_str())?;
        server.set(
            "Query",
            lua.create_function(
                move |lua, (_, domain, v4, v6, fake): (Value, Value, Value, Value, Value)| {
                    let (domain, opt) = parse_query_args(domain, v4, v6, fake, "server:Query")?;
                    let ctx = active_context(lua)?;
                    let (ipv4_enable, ipv6_enable) = DnsClient::resolve_ip_flags(strategy, &opt);
                    let flags = DnsClient::resolve_ip_flags(
                        entry.query_strategy.unwrap_or_default(),
                        &IPOption {
                            ipv4_enable,
                            ipv6_enable,
                            ..opt
                        },
                    );
                    let result =
                        if !opt.fake_enable && entry.ns.name().eq_ignore_ascii_case("FakeDNS") {
                            Err(Error::DnsEmptyResponse)
                        } else {
                            let entry = entry.clone();
                            block_on_query(&handle, ctx, async move {
                                DnsClient::query_server(&entry, &domain, flags).await
                            })
                        };
                    Ok(answer(result))
                },
            )?,
        )?;
        list.set(index + 1, server)?;
    }
    Ok(list)
}

pub(super) fn register(
    lua: &Lua,
    modules: &Table,
    servers: &[(String, Arc<ServerEntry>)],
    strategy: QueryStrategy,
) -> mlua::Result<()> {
    let handle = tokio::runtime::Handle::try_current().ok();
    let module = lua.create_table()?;
    module.set("Servers", servers_table(lua, servers, strategy, &handle)?)?;
    modules.set("xray.dns", module)
}

fn client_query(
    lua: &Lua,
    client: Arc<DnsClient>,
    handle: Option<tokio::runtime::Handle>,
    with_self: bool,
) -> mlua::Result<Function> {
    lua.create_function(move |lua, args: mlua::MultiValue| {
        let mut args = args.into_iter();
        if with_self {
            args.next();
        }
        let (domain, option) = parse_query_args(
            args.next().unwrap_or(Value::Nil),
            args.next().unwrap_or(Value::Nil),
            args.next().unwrap_or(Value::Nil),
            args.next().unwrap_or(Value::Nil),
            "dns.Query",
        )?;
        let ctx = active_context(lua)
            .map_err(|_| mlua::Error::runtime("dns.Query requires an active DNS query"))?;
        let client = client.clone();
        Ok(answer(block_on_query(&handle, ctx, async move {
            client.lookup_ip_with_option(&domain, option).await
        })))
    })
}

/// Register `xray.dns` for scripts backed by a DNS client (routing
/// scripts), mirroring Go's `dns.RegisterLua`: the configured `Servers`
/// list plus a client-wide `Query`. With no configured servers the client
/// is the local resolver, exposed as the single `localhost` server.
pub(crate) fn register_client(
    lua: &Lua,
    modules: &Table,
    client: Arc<DnsClient>,
) -> mlua::Result<()> {
    let handle = tokio::runtime::Handle::try_current().ok();
    let (servers, strategy) = client.lua_servers();
    let module = lua.create_table()?;
    if servers.is_empty() {
        let list = lua.create_table()?;
        let server = lua.create_table()?;
        server.set("ID", "localhost")?;
        server.set(
            "Query",
            client_query(lua, client.clone(), handle.clone(), true)?,
        )?;
        list.set(1, server)?;
        module.set("Servers", list)?;
    } else {
        module.set("Servers", servers_table(lua, &servers, strategy, &handle)?)?;
    }
    module.set("Query", client_query(lua, client, handle, false)?)?;
    modules.set("xray.dns", module)
}

pub(super) fn handler(lua: &Lua) -> mlua::Result<Function> {
    lua.globals()
        .get::<Function>("HandleDNSQuery")
        .map_err(|_| mlua::Error::runtime("DNS script must define HandleDNSQuery(...)"))
}
pub(super) fn read_query_result(
    (ips, ttl, err): (Value, Value, Value),
) -> Result<(Vec<IpAddr>, u32)> {
    if let Some(err) = read_error(err, "DNS script error must be an error or string") {
        return Err(err);
    }
    let ttl = read_u32(ttl, "DNS script returned invalid TTL")?;
    if ips.is_nil() {
        return Err(Error::DnsEmptyResponse);
    }
    let invalid = || Error::Message("DNS script IPs must be native IP slice userdata".into());
    let ips = ips
        .as_userdata()
        .ok_or_else(invalid)?
        .borrow::<Ips>()
        .map_err(|_| invalid())?;
    if ips.0.is_empty() {
        return Err(Error::DnsEmptyResponse);
    }
    Ok((ips.0.clone(), ttl))
}

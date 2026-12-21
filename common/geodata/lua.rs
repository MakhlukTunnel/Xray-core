use super::{
    domain_registry::{DOMAIN_REG, DynamicDomainMatcher},
    ip_registry::{DynamicIpMatcher, IP_REG},
    rule_parser::{parse_domain_rules_with_default, parse_ip_rules},
};
use crate::common::lua::luar::{Ip, Ips};
use mlua::{AnyUserData, Error, Lua, MultiValue, Table, UserData, UserDataMethods, Value};
use std::sync::Arc;
struct Domains(Arc<DynamicDomainMatcher>);
struct Addresses(Arc<DynamicIpMatcher>);
fn single(mut args: MultiValue) -> mlua::Result<Value> {
    if args.len() != 1 {
        return Err(Error::runtime("expected one matcher argument"));
    }
    Ok(args.pop_front().unwrap())
}
fn domain(args: MultiValue) -> mlua::Result<String> {
    match single(args)? {
        Value::String(s) => Ok(s.to_string_lossy()),
        _ => Err(Error::runtime("expected a domain string")),
    }
}
fn with_ips<T>(
    args: MultiValue,
    f: impl FnOnce(&[std::net::IpAddr]) -> mlua::Result<T>,
) -> mlua::Result<T> {
    match single(args)? {
        Value::Nil => f(&[]),
        Value::UserData(u) => f(&u.borrow::<Ips>()?.0),
        Value::Table(t) => {
            let values = t
                .sequence_values::<AnyUserData>()
                .map(|ip| Ok(ip?.borrow::<Ip>()?.0))
                .collect::<mlua::Result<Vec<_>>>()?;
            f(&values)
        }
        _ => Err(Error::runtime("expected IP list")),
    }
}
// Keep the same function object for both spellings, as gopher-luar does.
fn alias<T: UserData, M: UserDataMethods<T>>(m: &mut M) {
    m.add_meta_function(
        mlua::MetaMethod::Index,
        |_, (obj, key): (AnyUserData, String)| {
            use mlua::ObjectLike;
            let Some(first) = key.chars().next().filter(|c| c.is_ascii_lowercase()) else {
                return Ok(Value::Nil);
            };
            obj.get::<Value>(format!("{}{}", first.to_ascii_uppercase(), &key[1..]))
        },
    );
}
impl UserData for Domains {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        alias(m);
        m.add_method("MatchAny", |_, d, args| Ok(d.0.match_any(&domain(args)?)));
        m.add_method("Match", |_, d, args| {
            let indices = d.0.matches(&domain(args)?);
            Ok((!indices.is_empty()).then_some(indices))
        });
    }
}
impl UserData for Addresses {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        alias(m);
        m.add_method("Match", |_, a, args| match single(args)? {
            Value::UserData(v) => Ok(a.0.matches(v.borrow::<Ip>()?.0)),
            Value::Nil => Ok(false),
            _ => Err(Error::runtime("expected IP")),
        });
        m.add_method("AnyMatch", |_, a, args| {
            with_ips(args, |ips| Ok(a.0.any_match(ips)))
        });
        m.add_method("Matches", |_, a, args| {
            with_ips(args, |ips| Ok(a.0.matches_all(ips)))
        });
        m.add_method("FilterIPs", |_, a, args| {
            with_ips(args, |ips| {
                let (yes, no) = a.0.filter_ips(ips).map_err(Error::external)?;
                Ok((Ips(yes), Ips(no)))
            })
        });
        m.add_method("SetReverse", |_, a, v: bool| {
            a.0.set_reverse(v);
            Ok(())
        });
        m.add_method("ToggleReverse", |_, a, ()| {
            a.0.toggle_reverse();
            Ok(())
        });
    }
}
fn rules(args: MultiValue) -> mlua::Result<Vec<String>> {
    args.into_iter()
        .map(|v| match v {
            Value::String(s) => Ok(s.to_string_lossy()),
            _ => Err(Error::runtime("geodata rules must be strings")),
        })
        .collect()
}
pub fn register(lua: &Lua, modules: &Table) -> mlua::Result<()> {
    let module = lua.create_table()?;
    module.set(
        "BuildIPMatcher",
        lua.create_function(|_, args| {
            let rules = parse_ip_rules(&rules(args)?, None).map_err(Error::external)?;
            IP_REG
                .build_ip_matcher(&rules)
                .map(Addresses)
                .map_err(Error::external)
        })?,
    )?;
    module.set(
        "BuildDomainMatcher",
        lua.create_function(|_, args| {
            let rules =
                parse_domain_rules_with_default(&rules(args)?, None, 2).map_err(Error::external)?;
            DOMAIN_REG
                .build_domain_matcher(&rules)
                .map(Domains)
                .map_err(Error::external)
        })?,
    )?;
    modules.set("xray.geodata", module)
}

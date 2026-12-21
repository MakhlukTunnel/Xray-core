//! Native IP results are opaque to Lua except for read-only views.
use mlua::{AnyUserData, MetaMethod, UserData, UserDataMethods, Value};
use std::net::IpAddr;
#[derive(Clone, Copy)]
pub struct Ip(pub IpAddr);
pub struct Ips(pub Vec<IpAddr>);
fn readonly<T: UserData + 'static, M: UserDataMethods<T>>(m: &mut M) {
    for key in [MetaMethod::NewIndex, MetaMethod::Add] {
        m.add_meta_function(key, |_, _: mlua::MultiValue| -> mlua::Result<()> {
            Err(mlua::Error::runtime("slice is read-only"))
        });
    }
}
fn index<T: Copy>(items: &[T], i: usize) -> mlua::Result<T> {
    items
        .get(i.wrapping_sub(1))
        .copied()
        .ok_or_else(|| mlua::Error::runtime("index out of range"))
}
impl UserData for Ips {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        readonly(m);
        m.add_meta_method(MetaMethod::Len, |_, v, ()| Ok(v.0.len()));
        m.add_meta_method(MetaMethod::Index, |_, v, i: usize| index(&v.0, i).map(Ip));
        m.add_meta_function(MetaMethod::Call, |lua, values: AnyUserData| {
            let mut i = 0;
            lua.create_function_mut(move |_, _: mlua::MultiValue| {
                let items = values.borrow::<Ips>()?;
                i += 1;
                Ok((
                    items.0.get(i - 1).map(|_| i),
                    items.0.get(i - 1).copied().map(Ip),
                ))
            })
        });
    }
}
impl UserData for Ip {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        readonly(m);
        m.add_meta_method(MetaMethod::Len, |_, ip, ()| {
            Ok(if ip.0.is_ipv4() { 4 } else { 16 })
        });
        m.add_meta_method(MetaMethod::Index, |_, ip, i: Value| {
            let Value::Integer(i) = i else {
                return Ok(None);
            };
            match ip.0 {
                IpAddr::V4(v) => index(&v.octets(), i as usize),
                IpAddr::V6(v) => index(&v.octets(), i as usize),
            }
            .map(Some)
        });
        for key in ["String", "string"] {
            m.add_method(key, |_, ip, ()| Ok(ip.0.to_canonical().to_string()));
        }
        for key in ["Equal", "equal"] {
            m.add_method(key, |_, ip, other: AnyUserData| {
                Ok(ip.0.to_canonical() == other.borrow::<Ip>()?.0.to_canonical())
            });
        }
        m.add_method("IsLoopback", |_, ip, ()| Ok(ip.0.is_loopback()));
        m.add_method("IsUnspecified", |_, ip, ()| Ok(ip.0.is_unspecified()));
        m.add_method("IsMulticast", |_, ip, ()| Ok(ip.0.is_multicast()));
        m.add_method("DefaultMask", |_, ip, ()| {
            let IpAddr::V4(ip) = ip.0.to_canonical() else {
                return Ok(None);
            };
            let bits = match ip.octets()[0] {
                0..=127 => 8,
                128..=191 => 16,
                _ => 24,
            };
            Ok(Some(Mask((u32::MAX << (32 - bits)).to_be_bytes())))
        });
        m.add_method("MarshalText", |_, ip, ()| {
            Ok((ip.0.to_canonical().to_string().into_bytes(), Value::Nil))
        });
        m.add_method("To4", |_, ip, ()| {
            Ok(ip
                .0
                .to_canonical()
                .is_ipv4()
                .then(|| Ip(ip.0.to_canonical())))
        });
        m.add_method("To16", |_, ip, ()| {
            Ok(Ip(match ip.0 {
                IpAddr::V4(v) => IpAddr::V6(v.to_ipv6_mapped()),
                v => v,
            }))
        });
    }
}

struct Mask([u8; 4]);
impl UserData for Mask {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        readonly(m);
        m.add_meta_method(MetaMethod::Len, |_, _, ()| Ok(4));
        m.add_meta_method(MetaMethod::Index, |_, v, i: usize| index(&v.0, i));
        m.add_method("Size", |_, v, ()| {
            Ok((u32::from_be_bytes(v.0).count_ones(), 32))
        });
        m.add_method("String", |_, v, ()| {
            Ok(format!("{:08x}", u32::from_be_bytes(v.0)))
        });
    }
}

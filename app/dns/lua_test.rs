use super::lua::read_query_result;
use crate::common::{
    errors::Error,
    lua::{
        luar::{Ip, Ips},
        utils::NativeError,
    },
};
use mlua::Lua;
#[test]
fn read_lua_query_result() {
    let l = Lua::new();
    let g = l.globals();
    let ip = "127.0.0.1".parse().unwrap();
    g.set("ips", Ips(vec![ip])).unwrap();
    g.set("ip", Ip(ip)).unwrap();
    g.set("empty", Ips(vec![])).unwrap();
    g.set("native", NativeError(Error::Timeout)).unwrap();
    let query = |expr: &str| read_query_result(l.load(format!("return {expr}")).eval().unwrap());
    for ttl in [0, 45, u32::MAX] {
        assert_eq!(query(&format!("ips,{ttl}")).unwrap(), (vec![ip], ttl));
    }
    for expr in ["nil,0", "empty,0"] {
        assert!(matches!(query(expr), Err(Error::DnsEmptyResponse)));
    }
    assert!(matches!(query("nil,nil,native"), Err(Error::Timeout)));
    for ttl in ["1.5", "4294967296", "-1", "0/0", "nil", "'4'", "true"] {
        assert!(
            query(&format!("ips,{ttl}"))
                .unwrap_err()
                .to_string()
                .contains("invalid TTL")
        );
    }
    for (expr, msg) in [
        ("nil,nil,'blocked'", "blocked"),
        ("ips,60,false", "error or string"),
        ("'127.0.0.1',60", "native IP slice"),
        ("ip,60", "native IP slice"),
    ] {
        assert!(query(expr).unwrap_err().to_string().contains(msg));
    }
}

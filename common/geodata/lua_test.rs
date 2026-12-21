use crate::common::lua::luar::{Ip, Ips};
#[test]
fn matcher_aliases_arguments_and_filtering() {
    let l = mlua::Lua::new();
    let modules = l.create_table().unwrap();
    super::lua::register(&l, &modules).unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let g = l.globals();
    g.set("geo", modules.get::<mlua::Table>("xray.geodata").unwrap())
        .unwrap();
    g.set("ip", Ip(ip)).unwrap();
    g.set("ips", Ips(vec![ip, "8.8.8.8".parse().unwrap()]))
        .unwrap();
    l.load(
        r#"
        local m=geo.BuildIPMatcher('127.0.0.0/8','::1')
        assert(m.Match==m.match and m.Matches==m.matches and m.FilterIPs==m.filterIPs)
        assert(m:match(ip) and m:anyMatch(ips) and not m:Matches(ips))
        assert(m:matches({ip}) and not m:AnyMatch(nil))
        local a,b=m:filterIPs(ips)
        assert(#a==1 and #b==1 and a[1]:Equal(ip))
        local x,y=m:FilterIPs(nil)
        assert(#x==0 and #y==0)
        m:SetReverse(true)
        assert(not m:Match(ip))
        m:ToggleReverse()
        assert(m:Match(ip) and m.Reload==nil and m.reload==nil)
        local d=geo.BuildDomainMatcher('example.com','full:other.com')
        assert(d.Match==d.match and d.MatchAny==d.matchAny)
        assert(d:matchAny('www.example.com') and not d:MatchAny('www.other.com'))
        assert(d:Match('example.com')[1]==0)
        assert(not pcall(m.AnyMatch,m) and not pcall(m.FilterIPs,m,true))
        assert(not pcall(m.Match,m,true) and not pcall(m.AnyMatch,m,ips,true))
        assert(not pcall(d.MatchAny,d,123) and not pcall(d.Match,d,'a',true))
        assert(not pcall(geo.BuildIPMatcher,'bad') and not pcall(geo.BuildDomainMatcher,'a',false))
    "#,
    )
    .exec()
    .unwrap();
}

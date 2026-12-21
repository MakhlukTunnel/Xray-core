use super::luar::Ips;
#[test]
fn read_only_ip_views_and_owned_text() {
    let l = mlua::Lua::new();
    l.globals()
        .set(
            "ips",
            Ips(vec![
                "192.0.2.1".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ]),
        )
        .unwrap();
    l.load(
        r#"
        local function check(v)
            assert(not pcall(function() v[1]=0 end))
            assert(not pcall(function() return v+v[1] end))
        end
        check(ips)
        assert(#ips==2 and ips[1]:String()=='192.0.2.1')
        local count=0
        for i,ip in ips() do
            count=count+1
            assert(i==count and ip:Equal(ips[i]) and ip:Equal(ip:To16()))
            check(ip)
            check(ip:To16())
            assert(ip.AppendText==nil and ip.appendText==nil)
            if ip:To4() then
                check(ip:To4())
                local mask=ip:DefaultMask()
                check(mask)
                assert(mask[1]==255 and mask[4]==0 and mask:Size()==24)
            end
            local bytes,err=ip:MarshalText()
            assert(not err)
            bytes[1]=88
            assert(ip:String()~=string.char(88))
        end
        assert(count==2 and ips[1][1]==192 and ips[1]:String()=='192.0.2.1')
    "#,
    )
    .exec()
    .unwrap();
}

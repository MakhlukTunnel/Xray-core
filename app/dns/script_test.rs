use super::DnsClient;
use crate::{
    common::errors::Error,
    core::Instance,
    features::{dns::IPOption, feature::Feature},
    infra::conf::{dns::build, xray::ConfigLoader},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
struct Script(PathBuf);
impl Script {
    fn new(body: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "xray-dns-{}.lua",
            crate::common::uuid::Uuid::new_v4()
        ));
        fs::write(&path, body).unwrap();
        Self(path)
    }
    fn dns(&self) -> Value {
        json!({"script":self.0,"servers":[{"id":"primary","address":"localhost"}],"hosts":{"static.test":"192.0.2.42"}})
    }
    fn client(&self) -> crate::common::errors::Result<DnsClient> {
        DnsClient::from_protobuf(build(&self.dns())?)
    }
}
impl Drop for Script {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
const MAIN: &str = r#"
local dns = require('xray.dns')
assert(dns.Query == nil and #dns.Servers == 1)
local server=dns.Servers[1]
assert(server.ID=='primary')
local log=require('xray.log')
log.Info('DNS script loaded')
local geo=require('xray.geodata')
local loop=geo.BuildIPMatcher('127.0.0.0/8','::1/128')
local names=geo.BuildDomainMatcher('test')
local count=0
function HandleDNSQuery(d,a,b,f)
    count=count+1
    assert(d==string.lower(d) and names:MatchAny(d), d)
    if d=='error.test' then error('execution failed') end
    if d=='blocked.test' then return nil,nil,'blocked' end
    if d=='ttl.test' then return nil,-1 end
    if d=='invalid.test' then return {},60 end
    if d=='empty.test' then return nil,0 end
    if d=='type.test' then return nil,0,false end
    if d=='bad.test' then return server:Query(42,a,b,f) end
    if d=='slow.test' then while true do end end
    if d=='wrong.test' then return server:Query('127.0.0.1',false,true,f) end
    local ips,ttl,err=server:Query(a and '127.0.0.1' or '::1',a,b,f)
    if err then return nil,0,err end
    assert(type(ips)=='userdata' and #ips==1 and loop:AnyMatch(ips))
    local matched, excluded=loop:FilterIPs(ips)
    assert(#excluded==0 and loop:matches(matched))
    assert(matched[1]:Equal(ips[1]) and loop:Match(ips[1]))
    assert(not pcall(function() ips[1]=nil end))
    assert(not pcall(function() ips[1][1]=0 end))
    for _,ip in ips() do assert(ip:String()==tostring(ip)) end
    if d=='count.test' then return ips,count end
    if d=='fake.test' then assert(f) end
    return ips,ttl,err
end
"#;
#[tokio::test]
async fn snapshot_and_reuse_after_query_error() {
    let c = Script::new(MAIN).client().unwrap();
    c.start().unwrap();
    let lookup = |s| c.lookup_ip_with_option(s, IPOption::default());
    assert_eq!(lookup("static.test").await.unwrap().1, 10);
    assert_eq!(lookup("CoUnT.TeSt.").await.unwrap().1, 1);
    assert!(matches!(
        lookup("wrong.test").await,
        Err(Error::DnsEmptyResponse)
    ));
    assert!(
        lookup("invalid.test")
            .await
            .unwrap_err()
            .to_string()
            .contains("native IP slice")
    );
    assert_eq!(lookup("count.test").await.unwrap().1, 4);
    assert!(
        lookup("error.test")
            .await
            .unwrap_err()
            .to_string()
            .contains("execution failed")
    );
    assert_eq!(lookup("count.test").await.unwrap().1, 1);
    c.shutdown();
    assert!(lookup("count.test").await.is_err());
}
#[test]
fn rejects_invalid_startup() {
    for (code, phase) in [
        ("function HandleDNSQuery(", "prepare"),
        ("value=1", "initialize"),
        ("HandleDNSQuery=true", "initialize"),
        ("error('setup failed')", "initialize"),
    ] {
        let result = Script::new(code).client().and_then(|c| {
            c.shutdown();
            c.start()
        });
        assert!(result.unwrap_err().to_string().contains(phase));
    }
}
fn classify(err: Error) -> Value {
    if matches!(err, Error::DnsEmptyResponse) {
        return json!("empty");
    }
    let msg = err.to_string();
    for key in [
        "prepare",
        "initialize",
        "invalid TTL",
        "native IP slice",
        "error or string",
        "execution failed",
        "blocked",
        "deadline exceeded",
        "requires a domain",
    ] {
        if msg.contains(key) {
            return json!(key);
        }
    }
    panic!("unexpected DNS error {err}")
}
#[tokio::test]
#[ignore = "requires XRAY_SCRIPT_GO built in the official Go checkout"]
async fn independent_go_dns_script() {
    let mut requests = vec![];
    for (domain, mask) in [
        ("static.test", 3),
        ("COUNT.Test.", 3),
        ("wrong.test", 1),
        ("blocked.test", 1),
        ("ttl.test", 1),
        ("invalid.test", 1),
        ("empty.test", 1),
        ("type.test", 1),
        ("count.test", 1),
        ("error.test", 1),
        ("count.test", 1),
        ("bad.test", 1),
        ("count.test", 1),
        ("fake.test", 7),
        ("slow.test", 1),
        ("count.test", 1),
    ] {
        requests.push(json!({"domain":domain,"mask":mask}));
    }
    for mask in 0..8 {
        requests.push(json!({"domain":"ok.test","mask":mask}));
    }
    for body in [
        "function HandleDNSQuery(",
        "value=1",
        "HandleDNSQuery=true",
        "error('setup failed')",
        MAIN,
    ] {
        let script = Script::new(body);
        let config = json!({"log":{"loglevel":"none"},"dns":script.dns(),"outbounds":[{"protocol":"freedom"}]});
        let mut peer = Command::new(std::env::var("XRAY_SCRIPT_GO").unwrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        peer.stdin
            .take()
            .unwrap()
            .write_all(
                json!({"config":config,"requests":requests})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        let cfg = ConfigLoader::load_from_json_value(config).unwrap();
        let mut got = vec![];
        match Instance::new(cfg) {
            Err(e) => got.push(classify(e)),
            Ok(core) => match core.start().await {
                Err(e) => got.push(classify(e)),
                Ok(_) => {
                    for q in &requests {
                        let m = q["mask"].as_u64().unwrap();
                        let opt = IPOption {
                            ipv4_enable: m & 1 != 0,
                            ipv6_enable: m & 2 != 0,
                            fake_enable: m & 4 != 0,
                        };
                        got.push(
                            match core
                                .dns_client
                                .lookup_ip_with_option(q["domain"].as_str().unwrap(), opt)
                                .await
                            {
                                Ok(v) => json!(v),
                                Err(e) => classify(e),
                            },
                        );
                    }
                    core.close().unwrap();
                }
            },
        }
        let output = peer.wait_with_output().unwrap();
        assert!(output.status.success());
        let expected = serde_json::Deserializer::from_slice(&output.stdout)
            .into_iter::<Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(expected.len(), if body == MAIN { 24 } else { 1 });
        assert_eq!(got, expected);
    }
}

#[tokio::test]
#[ignore = "requires XRAY_SCRIPT_GO built in the official Go checkout"]
async fn independent_go_dns_script_fallback() {
    use std::io::{BufRead, BufReader};
    let exe = std::env::var("XRAY_SCRIPT_GO").unwrap();
    let script = Script::new(
        r#"
        local servers={}
        for _,s in ipairs(require('xray.dns').Servers) do servers[s.ID]=s end
        local allowed=require('xray.geodata').BuildIPMatcher('192.0.2.0/24','2001:db8::/32')
        function HandleDNSQuery(d,a,b,f)
            local ips,ttl,err=servers.primary:Query(d,a,b,f)
            if not err and allowed:AnyMatch(ips) then return ips,ttl end
            return servers.fallback:Query(d,a,b,f)
        end
    "#,
    );
    let requests = json!([{"domain":"Good.Test.","mask":1},{"domain":"other.test","mask":1},{"domain":"six.test","mask":2}]);
    for official in [true, false] {
        let mut server = Command::new(&exe)
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stream = BufReader::new(server.stdout.take().unwrap()).lines();
        let addresses: Vec<String> =
            serde_json::from_str(&stream.next().unwrap().unwrap()).unwrap();
        let config = json!({"log":{"loglevel":"none"},"dns":{"script":script.0,"disableCache":true,"servers":[{"address":addresses[0],"id":"primary"},{"address":addresses[1],"id":"fallback"}]},"outbounds":[{"protocol":"freedom"}]});
        let mut answers = vec![];
        if official {
            let mut core = Command::new(&exe)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            core.stdin
                .take()
                .unwrap()
                .write_all(
                    json!({"config":config,"requests":requests})
                        .to_string()
                        .as_bytes(),
                )
                .unwrap();
            let out = core.wait_with_output().unwrap();
            assert!(out.status.success());
            answers = serde_json::Deserializer::from_slice(&out.stdout)
                .into_iter::<Value>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        } else {
            let core = Instance::new(ConfigLoader::load_from_json_value(config).unwrap()).unwrap();
            core.start().await.unwrap();
            for q in requests.as_array().unwrap() {
                let opt = IPOption {
                    ipv4_enable: q["mask"] == 1,
                    ipv6_enable: q["mask"] == 2,
                    fake_enable: false,
                };
                let answer = core
                    .dns_client
                    .lookup_ip_with_option(q["domain"].as_str().unwrap(), opt)
                    .await
                    .unwrap();
                answers.push(json!(answer));
            }
            core.close().unwrap();
        }
        drop(server.stdin.take());
        let events: Value = serde_json::from_str(&stream.next().unwrap().unwrap()).unwrap();
        assert!(server.wait().unwrap().success());
        assert_eq!(
            events,
            json!([
                "0 good.test. A",
                "0 other.test. A",
                "1 other.test. A",
                "0 six.test. AAAA"
            ]),
            "official={official}"
        );
        assert_eq!(
            json!(answers),
            json!([
                [["192.0.2.11"], 30],
                [["203.0.113.7"], 60],
                [["2001:db8::11"], 30]
            ]),
            "official={official}"
        );
    }
}

#[tokio::test]
async fn fake_dns_requires_permission_and_default_is_local() {
    let script = Script::new(
        r#"
        local server=require('xray.dns').Servers[1]
        function HandleDNSQuery(d,a,b,f)
            if server.ID=='localhost' then return server:Query('127.0.0.1',a,b,f) end
            assert(server.ID=='fake')
            return server:Query(d,a,b,f)
        end
    "#,
    );
    for fake in [false, true] {
        let mut dns = json!({"script":script.0});
        if fake {
            dns["servers"] = json!([{"address":"fakedns","id":"fake"}]);
        }
        let client = DnsClient::from_protobuf(build(&dns).unwrap()).unwrap();
        client.start().unwrap();
        for fake_enable in [false, true] {
            let result = client
                .lookup_ip_with_option(
                    "good.example",
                    IPOption {
                        ipv4_enable: true,
                        ipv6_enable: false,
                        fake_enable,
                    },
                )
                .await;
            if fake && !fake_enable {
                assert!(matches!(result, Err(Error::DnsEmptyResponse)));
                continue;
            }
            let (ips, ttl) = result.unwrap();
            assert_eq!(ips.len(), 1);
            if fake {
                assert_eq!(ttl, 1);
                assert!(ips[0].to_string().starts_with("198.18."));
            } else {
                assert_eq!(ttl, 300);
                assert!(ips[0].is_loopback());
            }
        }
        client.shutdown();
    }
}

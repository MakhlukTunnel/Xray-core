use super::config::Config;
use super::conn::{new_conn_client, new_conn_server};

fn packets(id: i32, domain: &str) -> (usize, Vec<Vec<u8>>) {
    let config = Config {
        id,
        domain: domain.to_string(),
    };
    let mut conn = new_conn_client(&config).unwrap();
    let size = conn.size();
    let payload = b"mkcp-payload";
    let mut out = Vec::new();
    for _ in 0..3 {
        let mut buf = vec![0u8; size + payload.len()];
        buf[size..].copy_from_slice(payload);
        let n = conn.write_to(&mut buf);
        assert_eq!(n, buf.len());
        assert_eq!(conn.read_from(&buf), payload.len());
        if id == 0 {
            buf[0] = 0;
            buf[1] = 0;
        }
        out.push(buf);
    }
    (size, out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn mkcp_header_vectors_match_go_zero_state() {
    // Expected bytes are the Go serialization from a zero-valued
    // header struct (see testing/interop/finalmask).
    let (size, dns) = packets(0, "www.baidu.com");
    assert_eq!(size, 31);
    for packet in &dns {
        assert_eq!(
            hex(packet),
            "0000010000010000000000000377777705626169647503636f6d00000100016d6b63702d7061796c6f6164"
        );
    }
    let (size, dns) = packets(0, r"a\.b.example.com");
    assert_eq!(size, 33);
    assert_eq!(
        hex(&dns[0]),
        "00000100000100000000000003612e62076578616d706c6503636f6d00000100016d6b63702d7061796c6f6164"
    );

    let (size, dtls) = packets(1, "");
    assert_eq!(size, 13);
    assert_eq!(
        hex(&dtls[0]),
        "17fefd000000000000000000006d6b63702d7061796c6f6164"
    );
    assert_eq!(
        hex(&dtls[1]),
        "17fefd000000000000000100116d6b63702d7061796c6f6164"
    );
    assert_eq!(
        hex(&dtls[2]),
        "17fefd000000000000000200226d6b63702d7061796c6f6164"
    );

    let (size, srtp) = packets(2, "");
    assert_eq!(size, 4);
    assert_eq!(hex(&srtp[0]), "000000016d6b63702d7061796c6f6164");
    assert_eq!(hex(&srtp[2]), "000000036d6b63702d7061796c6f6164");

    let (size, utp) = packets(3, "");
    assert_eq!(size, 4);
    for packet in &utp {
        assert_eq!(hex(packet), "000000006d6b63702d7061796c6f6164");
    }

    let (size, wechat) = packets(4, "");
    assert_eq!(size, 13);
    assert_eq!(
        hex(&wechat[0]),
        "a10800000001001011183022306d6b63702d7061796c6f6164"
    );
    assert_eq!(
        hex(&wechat[2]),
        "a10800000003001011183022306d6b63702d7061796c6f6164"
    );

    let (size, wg) = packets(5, "");
    assert_eq!(size, 4);
    for packet in &wg {
        assert_eq!(hex(packet), "040000006d6b63702d7061796c6f6164");
    }
}

#[test]
fn mkcp_header_invalid_id_and_domain_errors_match_go() {
    for id in [6, -1] {
        let config = Config {
            id,
            domain: String::new(),
        };
        let err = new_conn_server(&config).err().unwrap().to_string();
        assert_eq!(
            err,
            format!("transport/internet/finalmask/mkcp/header: invalid id {id}")
        );
    }
    let config = Config {
        id: 0,
        domain: format!("{}.example.com", "a".repeat(64)),
    };
    assert_eq!(
        new_conn_client(&config).err().unwrap().to_string(),
        "bad rdata"
    );
    // A domain whose packed form exceeds the 256-byte Go buffer.
    let config = Config {
        id: 0,
        domain: vec!["a".repeat(63); 5].join("."),
    };
    assert_eq!(
        new_conn_client(&config).err().unwrap().to_string(),
        "buffer size too small"
    );
}

#[test]
#[ignore = "needs Go interop driver; set XRAY_FINALMASK_GO"]
fn independent_go_mkcp_header() {
    let driver = std::env::var("XRAY_FINALMASK_GO").expect("XRAY_FINALMASK_GO");
    let output = std::process::Command::new(driver).output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut lines = stdout.lines();
    for (id, domain) in [
        (0, "www.baidu.com"),
        (0, r"a\.b.example.com"),
        (1, ""),
        (2, ""),
        (3, ""),
        (4, ""),
        (5, ""),
    ] {
        let (size, packets) = packets(id, domain);
        for packet in packets {
            let expected = format!(
                "id={id} domain={domain:?} size={size} packet={}",
                hex(&packet)
            );
            assert_eq!(lines.next().unwrap(), expected);
        }
    }
    // Remaining lines are the Go error / MkcpLegacy.Build cases;
    // the Rust counterparts are asserted in the unit tests above
    // and in infra::conf tests.
    let rest: Vec<&str> = lines.collect();
    assert_eq!(rest.len(), 13, "{rest:?}");
    assert!(
        rest[0].ends_with("err=transport/internet/finalmask/mkcp/header: invalid id 6"),
        "{rest:?}"
    );
    assert!(
        rest[1].ends_with("err=transport/internet/finalmask/mkcp/header: invalid id -1"),
        "{rest:?}"
    );
    assert!(rest[2].ends_with("err=bad rdata"), "{rest:?}");
    assert!(
        rest[12].contains("err=infra/conf: invalid header bogus"),
        "{rest:?}"
    );
}

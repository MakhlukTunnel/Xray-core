use super::*;
use crate::core::wire::common::geodata::{Domain, GeoSite, domain::Attribute};
use std::io::Cursor;

#[test]
fn selected_entry_requires_both_tags_and_bounded_length() {
    let find = |data: &[u8]| {
        seek(
            &mut BufReader::new(Cursor::new(data)),
            b"TEST",
            data.len() as u64,
        )
    };
    for (tag, code_tag) in [(18, 10), (8, 10), (10, 26), (10, 8)] {
        assert!(find(&[tag, 6, code_tag, 4, b'T', b'E', b'S', b'T']).is_err());
    }
    assert!(
        find(&[
            10, 0x86, 128, 128, 128, 128, 128, 128, 128, 128, 2, 10, 4, b'T', b'E', b'S', b'T'
        ])
        .unwrap_err()
        .to_string()
        .contains("varint overflow")
    );
    assert!(
        find(&[10, 3, 10, 1, b'A', 10, 128, 128, 128, 128, 4])
            .unwrap_err()
            .to_string()
            .contains("invalid body length")
    );
    // Ignore unrelated invalid protobuf bodies before and after the selected code.
    let data = b"\x0a\x03\xff\xff\xff\x0a\x06\x0a\x04TEST\xff";
    let mut r = BufReader::new(Cursor::new(data));
    assert_eq!(seek(&mut r, b"TEST", data.len() as u64).unwrap(), 6);
    let mut body = [0; 6];
    r.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"\x0a\x04TEST");
}
fn decode(bytes: &[u8], attrs: &str) -> Result<Vec<(i32, String)>> {
    let mut out = Vec::new();
    SiteDecoder::new(attrs, &mut |kind, value| out.push((kind, value.into())))
        .read(&mut Cursor::new(bytes), bytes.len())?;
    Ok(out)
}
#[test]
fn repeated_fields_unknown_fields_and_utf8_follow_primary() {
    let domain =
        b"\x12\x17\x08\x03\x12\x01a\x08\x02\x12\x01b\x1a\x09\x0a\x02cn\x0a\x03ads\x48\x01\x00";
    let valid = &domain[..domain.len() - 1];
    assert_eq!(decode(valid, "ads").unwrap(), [(2, "b".to_owned())]);
    assert!(decode(valid, "cn").unwrap().is_empty());
    assert_eq!(
        decode(b"\x12\x06\x0a\x01x\x12\x01a", "").unwrap(),
        [(0, "a".to_owned())]
    );
    for bad in [
        domain.as_slice(),
        b"\x12\x03\x12\x01\xff",
        b"\x12\x05\x1a\x03\x0a\x01\xff",
        b"\x2c",
        b"\x12\x05\x08",
    ] {
        assert!(decode(bad, "").is_err());
    }
}
#[test]
fn windowed_read_matches_whole_message_across_boundaries() {
    let mut site = GeoSite {
        code: "BIG".into(),
        domain: (0..12000)
            .map(|i| Domain {
                r#type: 2,
                value: format!("host{i}.{}.example.com", "y".repeat(i % 30)),
                attribute: if i % 3 == 0 {
                    vec![Attribute {
                        key: "cn".into(),
                        ..Default::default()
                    }]
                } else {
                    vec![]
                },
            })
            .collect(),
    };
    site.domain.insert(
        8000,
        Domain {
            r#type: 1,
            value: "a".repeat(90000),
            ..Default::default()
        },
    );
    let bytes = site.encode_to_vec();
    let check = |bytes: &[u8]| {
        let reference = GeoSite::decode(bytes);
        for attrs in ["", "cn"] {
            let actual = decode(bytes, attrs);
            if let Ok(expected) = &reference {
                assert!(
                    actual.unwrap().into_iter().eq(expected
                        .domain
                        .iter()
                        .filter(|d| attrs.is_empty() || d.attribute.iter().any(|a| a.key == attrs))
                        .map(|d| (d.r#type, d.value.clone())))
                );
            } else {
                assert!(actual.is_err());
            }
        }
    };
    check(&bytes);
    for off in [
        3,
        40,
        4000,
        WINDOW - 1,
        WINDOW,
        WINDOW + 1,
        2 * WINDOW - 2,
        2 * WINDOW,
    ] {
        check(&bytes[..off]);
        let mut mutated = bytes.clone();
        mutated[off] ^= 255;
        check(&mutated);
    }
}

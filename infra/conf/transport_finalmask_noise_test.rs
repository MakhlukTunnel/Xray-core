//! Mirrors Go infra/conf/transport_finalmask_noise_test.go.
use super::transport_finalmask::{BuiltMask, NoiseConfig, build_mask, parse_noise_exp};

fn build_noise(settings: serde_json::Value) -> NoiseConfig {
    match build_mask("noise", Some(&settings), false).unwrap() {
        BuiltMask::Noise(config) => config,
        other => panic!("unexpected {other:?}"),
    }
}

fn exp_config(exp: &str) -> NoiseConfig {
    build_noise(serde_json::json!({"noise": [{"type": "exp", "packet": exp}]}))
}

#[test]
fn noise_exp_segments_like_go() {
    let cfg = exp_config("<b 0d0a0d0a><t><r 24><rc 20-40><rd 8><c><n>");
    let segments = &cfg.items[0].segments;
    assert_eq!(segments.len(), 7);
    let want: [(i32, &[u8], i64, i64); 7] = [
        (0, &[0x0d, 0x0a, 0x0d, 0x0a], 0, 0),
        (4, &[], 0, 0),
        (1, &[], 24, 24),
        (2, &[], 20, 40),
        (3, &[], 8, 8),
        (5, &[], 0, 0),
        (6, &[], 0, 0),
    ];
    for (segment, (kind, bytes, min, max)) in segments.iter().zip(want) {
        assert_eq!(segment.kind, kind);
        assert_eq!(segment.bytes, bytes);
        assert_eq!(segment.min_size, min);
        assert_eq!(segment.max_size, max);
    }
    // Hex prefix stripped, whitespace tolerated.
    assert_eq!(
        exp_config("<b 0x16030100>").items[0].segments[0].bytes,
        vec![0x16, 0x03, 0x01, 0x00]
    );
    assert!(parse_noise_exp("  <b 00>  <t>  ").is_ok());
    assert_eq!(
        exp_config("<b 0d 0a 0d 0a>").items[0].segments[0].bytes,
        b"\r\n\r\n".to_vec()
    );
}

#[test]
fn noise_exp_rejects_like_go() {
    for exp in [
        "<x 1>",
        "<b>",
        "<b zz>",
        "<b 0d0>",
        "<r>",
        "<r -1>",
        "<r 40-20>",
        "<r 70000>",
        "<t 5>",
        "<n 5>",
        "garbage<t>",
        "<t> tail",
        "<t><b>",
    ] {
        assert!(parse_noise_exp(exp).is_err(), "{exp}");
    }
    // exp with rand conflicts; packet must be a string.
    for settings in [
        serde_json::json!({"noise": [{"type": "exp", "packet": "<t>", "rand": "10-20"}]}),
        serde_json::json!({"noise": [{"type": "exp"}]}),
        serde_json::json!({"noise": [{"type": "exp", "packet": [1, 2]}]}),
        serde_json::json!({"noise": [{"type": "exp", "packet": 5}]}),
    ] {
        assert!(
            build_mask("noise", Some(&settings), false).is_err(),
            "{settings}"
        );
    }
}

#[test]
fn noise_from_json_like_go() {
    let cfg = build_noise(serde_json::json!({"noise": [
        {"type": "exp", "packet": "<b 504f5354><rd 10-20>", "delay": "1-3"},
        {"type": "EXP", "packet": "<t>"},
        {"type": "str", "packet": "<t>"},
        {"rand": "10-20"}
    ]}));
    assert_eq!(cfg.items[0].segments.len(), 2);
    assert_eq!((cfg.items[0].delay_min, cfg.items[0].delay_max), (1, 3));
    assert_eq!(cfg.items[1].segments.len(), 1);
    assert_eq!(cfg.items[1].segments[0].kind, 4);
    assert!(cfg.items[2].segments.is_empty());
    assert_eq!(cfg.items[2].packet, b"<t>".to_vec());
    assert!(cfg.items[3].segments.is_empty());
    assert_eq!((cfg.items[3].rand_min, cfg.items[3].rand_max), (10, 20));
}

#[test]
fn noise_script_like_go() {
    let dir = std::env::temp_dir().join(format!("xray-noise-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("noise.lua");
    std::fs::write(
        &path,
        "function HandleNoise(plan, address) plan:Add(\"n\") end\n",
    )
    .unwrap();
    let cfg = build_noise(serde_json::json!({
        "script": path.to_str().unwrap(),
        "reset": "30-60"
    }));
    assert_eq!(cfg.script, path.to_str().unwrap());
    assert!(cfg.items.is_empty());
    assert_eq!((cfg.reset_min, cfg.reset_max), (30, 60));

    let invalid = dir.join("invalid.lua");
    std::fs::write(&invalid, "function HandleNoise(").unwrap();
    for settings in [
        serde_json::json!({"script": path.to_str().unwrap(), "noise": [{"rand": "10-20"}]}),
        serde_json::json!({"script": dir.join("absent.lua").to_str().unwrap()}),
        serde_json::json!({"script": invalid.to_str().unwrap()}),
    ] {
        assert!(
            build_mask("noise", Some(&settings), false).is_err(),
            "{settings}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

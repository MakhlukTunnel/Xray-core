use super::decode;

#[test]
fn decode_formats_and_errors_match_primary_go() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../testing/interop/base64/fixture.json")).unwrap();
    for case in fixture["decodes"].as_array().unwrap() {
        let input = crate::common::hex::decode(case["input_hex"].as_str().unwrap()).unwrap();
        match decode(&input) {
            Ok(data) => {
                assert_eq!(case["error"], "", "{case}");
                assert_eq!(
                    crate::common::hex::encode(data),
                    case["output_hex"],
                    "{case}"
                );
            }
            Err(error) => assert_eq!(error.to_string(), case["error"], "{case}"),
        }
    }
    for case in fixture["encodes"].as_array().unwrap() {
        let expected = crate::common::hex::decode(case["input_hex"].as_str().unwrap()).unwrap();
        for format in ["plain", "gzip"] {
            assert_eq!(
                decode(case[format].as_str().unwrap().as_bytes()).unwrap(),
                expected
            );
        }
    }
}

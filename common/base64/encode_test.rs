use super::{GZIP_PREFIX, encode};
use crate::common::base64::{Engine, engine::general_purpose::STANDARD};
use std::io::Read;

#[test]
fn encode_formats_preserve_bytes_and_highest_compression_header() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../testing/interop/base64/fixture.json")).unwrap();
    for case in fixture["encodes"].as_array().unwrap() {
        let data = crate::common::hex::decode(case["input_hex"].as_str().unwrap()).unwrap();
        assert_eq!(encode(&data, false).unwrap(), case["plain"]);
        let compressed = encode(&data, true).unwrap();
        let compressed = STANDARD
            .decode(compressed.strip_prefix(GZIP_PREFIX).unwrap())
            .unwrap();
        assert_eq!(&compressed[..10], &[31, 139, 8, 0, 0, 0, 0, 0, 2, 255]);
        // Independent of the production gzip decoder, matching upstream's test.
        let mut reader = flate2::read::GzDecoder::new(compressed.as_slice());
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, data);
    }
}

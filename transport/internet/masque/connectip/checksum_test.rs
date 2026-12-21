use super::checksum::calculate_ipv4_checksum;

#[test]
fn test_calculate_ipv4_checksum() {
    // RFC 1071 example header (checksum field zeroed here; the function
    // skips bytes 10..12 either way).
    let header = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];
    assert_eq!(calculate_ipv4_checksum(&header), 0xb861);
    // A header carrying its checksum verifies to zero when summed
    // including the field; the function ignores the field, so the
    // result is unchanged.
    let mut with_checksum = header;
    with_checksum[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
    assert_eq!(calculate_ipv4_checksum(&with_checksum), 0xb861);
}

#[cfg(test)]
mod tests {
    use super::super::multi_buffer::MultiBuffer;

    #[test]
    fn test_multi_buffer_append_and_to_vec() {
        let mut mb1 = MultiBuffer::from_bytes(b"hello ");
        let mut mb2 = MultiBuffer::from_bytes(b"world");

        assert_eq!(mb1.len(), 6);
        assert_eq!(mb2.len(), 5);

        mb1.append(&mut mb2);
        assert_eq!(mb1.len(), 11);
        assert_eq!(mb1.to_vec(), b"hello world");

        mb1.clear();
        assert!(mb1.is_empty());
        assert_eq!(mb1.len(), 0);
    }

    /// Mirrors Go TestMultiBufferReadAllToByte's file case: the fixture
    /// under data/ round-trips through MultiBuffer chunking unchanged.
    #[test]
    fn test_multi_buffer_read_all_to_byte_fixture() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/common/buf/data/test_MultiBufferReadAllToByte.dat"
        );
        let cnt = std::fs::read(path).expect("read fixture");
        assert_eq!(cnt.len(), 2319);
        let mut mb = MultiBuffer::new();
        for chunk in cnt.chunks(1024) {
            mb.append_bytes(chunk);
        }
        assert_eq!(mb.len(), cnt.len());
        assert_eq!(mb.to_vec(), cnt);
    }
}

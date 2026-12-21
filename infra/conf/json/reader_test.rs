#[cfg(test)]
mod tests {
    use super::super::reader::parse_json_value;

    #[test]
    fn test_json_reader() {
        let v = parse_json_value(r#"{"key": "value"}"#).unwrap();
        assert_eq!(v["key"], "value");
    }

    #[test]
    fn upstream_comment_filter_scenarios() {
        use super::super::reader::filter_comments;
        // infra/conf/json/reader_test.go TestReader and TestReader1.
        let cases = [
            (
                "\ncontent #comment 1\n#comment 2\ncontent 2",
                "\ncontent \n\ncontent 2",
            ),
            ("content", "content"),
            (" ", " "),
            ("con/*abcd*/tent", "content"),
            (
                "\ntext // adlkhdf /*\n//comment adfkj\ntext 2*/",
                "\ntext \n\ntext 2*",
            ),
            (r#""//"content"#, r#""//"content"#),
            ("abcd'//'abcd", "abcd'//'abcd"),
            (r#""\"""#, r#""\"""#),
            (r#"\"/*abcd*/\""#, r#"\"\""#),
            (
                "loooooooooooooooooooooooooooooooooooooooog",
                "loooooooooooooooooooooooooooooooooooooooog",
            ),
            (
                r#"{"t": "\/testlooooooooooooooooooooooooooooong"}"#,
                r#"{"t": "\/testlooooooooooooooooooooooooooooong"}"#,
            ),
            (r#"{"t": "\/test"}"#, r#"{"t": "\/test"}"#),
            (r#""\// fake comment""#, r#""\// fake comment""#),
            (r#""\/\/\/\/\/""#, r#""\/\/\/\/\/""#),
        ];
        for (input, expected) in cases {
            assert_eq!(
                filter_comments(input.as_bytes()),
                expected.as_bytes(),
                "{input:?}"
            );
        }
    }
}

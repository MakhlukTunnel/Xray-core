use super::{Type, to_domain};
#[test]
fn raw_matcher_boundaries_and_regex() {
    for (kind, input, hit) in [
        (Type::Domain, "www.example.com", true),
        (Type::Domain, "example.com", true),
        (Type::Domain, "www.e3ample.com", false),
        (Type::Domain, "xample.com", false),
        (Type::Domain, "xexample.com", false),
        (Type::Full, "example.com", true),
        (Type::Full, "xexample.com", false),
        (Type::Regex, "examplexcom", true),
    ] {
        assert_eq!(
            kind.matcher("example.com").unwrap().matches(input),
            hit,
            "{input}"
        );
    }
}
#[test]
fn strict_domain_patterns_use_punycode_and_reuse_lowercase_ascii() {
    assert!(matches!(
        to_domain("example.com").unwrap(),
        std::borrow::Cow::Borrowed("example.com")
    ));
    assert_eq!(to_domain("eXAMPLE.cOm").unwrap(), "example.com");
    for s in ["example.公益", "eXAMPLE.公益"] {
        assert_eq!(to_domain(s).unwrap(), "example.xn--55qw42g");
    }
    for s in ["{", "Mijia Cloud", "Mijia_Cloud.com", "Mijia Cloud.公司"] {
        assert!(to_domain(s).is_err());
    }
    assert!(
        Type::Domain
            .new_domain_pattern("eXAMPLE.公益")
            .unwrap()
            .matches("www.example.xn--55qw42g")
    );
    assert!(
        Type::Regex
            .new_domain_pattern("^X_.*")
            .unwrap()
            .matches("X_case")
    );
    assert!(Type::Full.matcher("X_case").unwrap().matches("X_case"));
}

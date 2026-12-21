//! Mirrors Go `proxy/masque/account_test.go`.

use super::account::{MemoryAccount, MemoryUser, Validator};
use super::config_pb::Account;

fn user(email: &str, pass: &str) -> MemoryUser {
    MemoryUser {
        email: email.into(),
        level: 0,
        account: MemoryAccount {
            password: pass.into(),
        },
    }
}

#[test]
fn memory_account_proto_roundtrip() {
    let account = MemoryAccount::from_proto(&Account {
        password: "secret".into(),
    });
    assert_eq!(account.password, "secret");
    assert!(account.equals(&MemoryAccount {
        password: "secret".into()
    }));
    assert!(!account.equals(&MemoryAccount {
        password: "other".into()
    }));
    assert_eq!(account.to_proto().password, "secret");
}

#[test]
fn validator_cases() {
    let validator = Validator::new();
    assert!(validator.add(user("", "pass")).is_err());
    assert!(validator.add(user("a:b", "pass")).is_err());
    assert!(validator.add(user("a@example.com", "")).is_err());
    let added = validator.add(user("User@Example.com", "pass")).unwrap();
    assert!(validator.add(user("user@example.com", "pass")).is_err());
    assert_eq!(validator.count(), 1);
    assert!(validator.contains(&added));
    assert!(validator.get("user@example.com", "pass").is_some());
    assert!(validator.get("USER@example.com", "pass").is_some());
    assert!(validator.get("user@example.com", "wrong").is_none());
    assert!(validator.get("nobody@example.com", "pass").is_none());
    assert_eq!(
        validator.get_by_email("USER@EXAMPLE.COM").unwrap().email,
        "User@Example.com"
    );
    assert_eq!(validator.get_all().len(), 1);
    assert!(validator.del_by_email("nobody@example.com").is_err());
    validator.del_by_email("user@example.com").unwrap();
    assert_eq!(validator.count(), 0);
    assert!(!validator.contains(&added));
}

//! Ordered user registry following Xray-core proxy/shadowsocks/validator.go.
use super::config::{Account, CipherType};
use crate::common::{
    errors::{Error, Result},
    protocol::user_pb::User,
    serial::TypedMessage,
};
use prost::Message;
use std::sync::{Arc, RwLock};

pub struct MemoryUser {
    pub account: Account,
    pub email: String,
    pub level: u32,
}
impl MemoryUser {
    pub fn from_protobuf(user: User) -> Result<Self> {
        let account = user
            .account
            .ok_or_else(|| Error::Config("Account is missing".into()))?;
        if account.type_name() != "xray.proxy.shadowsocks.Account" {
            return Err(Error::Config(format!(
                "Unknown account type: {}",
                account.type_name()
            )));
        }
        let config = super::config_pb::Account::decode(account.value.as_slice())
            .map_err(|e| Error::Config(format!("invalid Shadowsocks account: {e}")))?;
        Ok(Self {
            account: Account::from_protobuf(config)?,
            email: user.email,
            level: user.level,
        })
    }
    pub fn to_protobuf(&self) -> User {
        User {
            email: self.email.clone(),
            level: self.level,
            account: Some(TypedMessage::new(
                "xray.proxy.shadowsocks.Account",
                self.account.to_protobuf().encode_to_vec(),
            )),
        }
    }
}
#[derive(Default)]
pub struct Validator {
    users: RwLock<Vec<Arc<MemoryUser>>>,
}
impl Validator {
    pub fn add(&self, user: MemoryUser) {
        // All ciphers in this baseline are AEAD; duplicate emails/passwords are
        // allowed and matching returns the first inserted account.
        self.users.write().unwrap().push(Arc::new(user));
    }
    pub fn del(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(Error::Config("Email must not be empty.".into()));
        }
        let email = go_lower(email);
        let mut users = self.users.write().unwrap();
        let index = users
            .iter()
            .position(|user| equal_fold(&user.email, &email))
            .ok_or_else(|| Error::NotFound(format!("User {email} not found.")))?;
        users.swap_remove(index);
        Ok(())
    }
    pub fn get_by_email(&self, email: &str) -> Option<Arc<MemoryUser>> {
        if email.is_empty() {
            return None;
        }
        let email = go_lower(email);
        self.users
            .read()
            .unwrap()
            .iter()
            .find(|user| equal_fold(&user.email, &email))
            .cloned()
    }
    pub fn get_all(&self) -> Vec<Arc<MemoryUser>> {
        self.users.read().unwrap().clone()
    }
    pub fn get_count(&self) -> usize {
        self.users.read().unwrap().len()
    }
    pub fn match_tcp(&self, probe: &[u8]) -> Result<Arc<MemoryUser>> {
        self.users
            .read()
            .unwrap()
            .iter()
            .find(|user| user.account.matches_tcp_probe(probe))
            .cloned()
            .ok_or_else(|| Error::AuthFailed("Not Found".into()))
    }
    pub fn decode_udp(
        &self,
        packet: &[u8],
    ) -> Result<(Arc<MemoryUser>, crate::common::net::Destination, Vec<u8>)> {
        for user in self.users.read().unwrap().iter() {
            if let Ok((dest, payload)) = super::protocol::parse_udp_packet(&user.account, packet) {
                return Ok((user.clone(), dest, payload));
            }
        }
        Err(Error::AuthFailed("Not Found".into()))
    }
}
// Go uses Unicode simple lowercase (one rune per input rune). Rust's
// lowercase expands dotted capital I to two codepoints, so handle it explicitly.
fn go_lower(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c == '\u{0130}' {
                'i'
            } else {
                c.to_lowercase().next().unwrap()
            }
        })
        .collect()
}
// regex uses Unicode simple case folding, as does Go strings.EqualFold.
fn equal_fold(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    regex::RegexBuilder::new(&format!("\\A{}\\z", regex::escape(a)))
        .case_insensitive(true)
        .build()
        .is_ok_and(|pattern| pattern.is_match(b))
}
pub fn is_valid_password(cipher: CipherType, password: &str) -> bool {
    cipher != CipherType::Unknown && !password.is_empty()
}

impl crate::proxy::UserManager for Validator {
    fn add_user(&self, user: User) -> Result<()> {
        self.add(MemoryUser::from_protobuf(user)?);
        Ok(())
    }
    fn remove_user(&self, email: &str) -> Result<()> {
        self.del(email)
    }
    fn get_user(&self, email: &str) -> Option<User> {
        self.get_by_email(email).map(|user| user.to_protobuf())
    }
    fn get_users(&self) -> Vec<User> {
        self.get_all()
            .iter()
            .map(|user| user.to_protobuf())
            .collect()
    }
    fn get_users_count(&self) -> usize {
        self.get_count()
    }
}

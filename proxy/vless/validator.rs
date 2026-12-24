use crate::common::errors::{Error, Result};
use crate::common::protocol::{User, user_pb};
use crate::common::serial::TypedMessage;
use crate::common::uuid::Uuid;
use crate::common::uuid::process_uuid;
use prost::Message;
use std::collections::HashMap;
use std::sync::RwLock;

const ACCOUNT_TYPE: &str = "xray.proxy.vless.Account";

pub trait Validator: Send + Sync {
    fn get(&self, id: &Uuid) -> Option<User>;
    fn add(&self, user: User) -> Result<()>;
    fn add_api_user(&self, user: user_pb::User) -> Result<()>;
    fn get_flow(&self, id: &Uuid) -> Option<String>;
    fn get_reverse(&self, id: &Uuid) -> Option<crate::proxy::vless::account::ReverseProto>;
    fn del(&self, email: &str) -> Result<()>;
    fn get_api_user(&self, email: &str) -> Option<user_pb::User>;
    fn get_api_users(&self) -> Vec<user_pb::User>;
    fn get_count(&self) -> usize;
}

#[derive(Default)]
struct Registry {
    users: HashMap<
        [u8; 16],
        (
            User,
            String,
            Option<crate::proxy::vless::account::ReverseProto>,
        ),
    >,
    emails: HashMap<String, (User, user_pb::User)>,
}

pub struct MemoryValidator {
    registry: RwLock<Registry>,
}

impl MemoryValidator {
    pub fn new() -> Self {
        Self {
            registry: RwLock::new(Registry::default()),
        }
    }

    fn api_user(user: &User) -> user_pb::User {
        let account = crate::proxy::vless::account::AccountProto {
            id: user.id.to_string(),
            ..Default::default()
        };
        user_pb::User {
            level: user.level,
            email: user.email.clone(),
            account: Some(TypedMessage::new(ACCOUNT_TYPE, account.encode_to_vec())),
        }
    }

    fn decode_api_user(proto: &user_pb::User) -> Result<User> {
        let account = proto
            .account
            .as_ref()
            .ok_or_else(|| Error::Config("Account is missing".into()))?;
        if account.type_name() != ACCOUNT_TYPE {
            return Err(Error::Config(format!(
                "Unknown account type: {}",
                account.type_name()
            )));
        }
        let account = crate::proxy::vless::account::AccountProto::decode(account.value.as_slice())
            .map_err(|error| Error::Config(format!("invalid VLESS account: {error}")))?;
        if !matches!(account.flow.as_str(), "" | "xtls-rprx-vision") {
            return Err(Error::Config(format!(
                "unsupported VLESS user flow: {}",
                account.flow
            )));
        }
        let id = Uuid::parse_str(&account.id)
            .map_err(|error| Error::Config(format!("failed to parse ID: {error}")))?;
        Ok(User {
            id,
            email: proto.email.clone(),
            level: proto.level,
        })
    }

    fn insert(registry: &mut Registry, user: User, proto: user_pb::User) -> Result<()> {
        let id = process_uuid(*user.id.as_bytes());
        let decoded = proto.account.as_ref().and_then(|account| {
            crate::proxy::vless::account::AccountProto::decode(account.value.as_slice()).ok()
        });
        let flow = decoded
            .as_ref()
            .map(|account| account.flow.clone())
            .unwrap_or_default();
        let reverse = decoded.and_then(|account| account.reverse);
        if !user.email.is_empty() {
            let key = go_lower(&user.email);
            if registry.emails.contains_key(&key) {
                return Err(Error::Config(format!(
                    "User email '{}' already exists",
                    user.email
                )));
            }
            registry.emails.insert(key, (user.clone(), proto));
        }
        registry.users.insert(id, (user, flow, reverse));
        Ok(())
    }
}

impl Default for MemoryValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl Validator for MemoryValidator {
    fn get(&self, id: &Uuid) -> Option<User> {
        let normalized = process_uuid(*id.as_bytes());
        self.registry
            .read()
            .ok()?
            .users
            .get(&normalized)
            .map(|(user, _, _)| user.clone())
    }

    fn add(&self, user: User) -> Result<()> {
        let proto = Self::api_user(&user);
        let mut registry = self
            .registry
            .write()
            .map_err(|error| Error::Other(format!("Lock poisoned: {error}")))?;
        Self::insert(&mut registry, user, proto)
    }

    fn add_api_user(&self, proto: user_pb::User) -> Result<()> {
        let user = Self::decode_api_user(&proto)?;
        let mut registry = self
            .registry
            .write()
            .map_err(|error| Error::Other(format!("Lock poisoned: {error}")))?;
        Self::insert(&mut registry, user, proto)
    }

    fn get_flow(&self, id: &Uuid) -> Option<String> {
        let normalized = process_uuid(*id.as_bytes());
        let registry = self.registry.read().ok()?;
        registry
            .users
            .get(&normalized)
            .map(|(_, flow, _)| flow.clone())
    }

    fn get_reverse(&self, id: &Uuid) -> Option<crate::proxy::vless::account::ReverseProto> {
        let normalized = process_uuid(*id.as_bytes());
        self.registry
            .read()
            .ok()?
            .users
            .get(&normalized)
            .and_then(|(_, _, reverse)| reverse.clone())
    }

    fn del(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(Error::Config("Email cannot be empty".into()));
        }
        let mut registry = self
            .registry
            .write()
            .map_err(|error| Error::Other(format!("Lock poisoned: {error}")))?;
        let (user, _) = registry
            .emails
            .remove(&go_lower(email))
            .ok_or_else(|| Error::NotFound(format!("User '{}' not found", email)))?;
        registry.users.remove(&process_uuid(*user.id.as_bytes()));
        Ok(())
    }

    fn get_api_user(&self, email: &str) -> Option<user_pb::User> {
        self.registry
            .read()
            .ok()?
            .emails
            .get(&go_lower(email))
            .map(|(_, proto)| proto.clone())
    }

    fn get_api_users(&self) -> Vec<user_pb::User> {
        self.registry
            .read()
            .map(|registry| {
                registry
                    .emails
                    .values()
                    .map(|(_, proto)| proto.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn get_count(&self) -> usize {
        self.registry
            .read()
            .map(|registry| registry.emails.len())
            .unwrap_or(0)
    }
}

fn go_lower(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character == '\u{0130}' {
                'i'
            } else {
                character.to_lowercase().next().unwrap()
            }
        })
        .collect()
}

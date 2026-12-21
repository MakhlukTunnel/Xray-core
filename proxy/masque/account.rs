//! MASQUE account + user validator, mirroring Go
//! `proxy/masque/account.go`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use super::config_pb::Account;
use crate::common::errors::{Error, Result};

/// Go `MemoryAccount`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryAccount {
    pub password: String,
}

impl MemoryAccount {
    /// Go `Account.AsAccount`.
    pub fn from_proto(account: &Account) -> Self {
        Self {
            password: account.password.clone(),
        }
    }

    /// Go `MemoryAccount.Equals`.
    pub fn equals(&self, other: &MemoryAccount) -> bool {
        self.password == other.password
    }

    /// Go `MemoryAccount.ToProto`.
    pub fn to_proto(&self) -> Account {
        Account {
            password: self.password.clone(),
        }
    }
}

/// Go `protocol.MemoryUser` slice the MASQUE server keeps.
#[derive(Debug, Clone)]
pub struct MemoryUser {
    pub email: String,
    pub level: u32,
    pub account: MemoryAccount,
}

/// Go `validator`.
#[derive(Default)]
pub struct Validator {
    users: RwLock<HashMap<String, Arc<MemoryUser>>>,
}

impl Validator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, user: MemoryUser) -> Result<Arc<MemoryUser>> {
        if user.email.is_empty() || user.email.contains(':') {
            return Err(Error::Message(format!("invalid email {}", user.email)));
        }
        if user.account.password.is_empty() {
            return Err(Error::Message(format!("empty password for {}", user.email)));
        }
        let email = user.email.to_lowercase();
        let mut users = self.users.write().unwrap();
        if users.contains_key(&email) {
            return Err(Error::Message(format!(
                "user {} already exists",
                user.email
            )));
        }
        let user = Arc::new(user);
        users.insert(email, user.clone());
        Ok(user)
    }

    pub fn del_by_email(&self, email: &str) -> Result<Arc<MemoryUser>> {
        let key = email.to_lowercase();
        self.users
            .write()
            .unwrap()
            .remove(&key)
            .ok_or_else(|| Error::Message(format!("user {email} not found")))
    }

    pub fn contains(&self, user: &Arc<MemoryUser>) -> bool {
        self.users
            .read()
            .unwrap()
            .get(&user.email.to_lowercase())
            .is_some_and(|stored| Arc::ptr_eq(stored, user))
    }

    pub fn get(&self, email: &str, password: &str) -> Option<Arc<MemoryUser>> {
        let user = self
            .users
            .read()
            .unwrap()
            .get(&email.to_lowercase())
            .cloned()?;
        // Go subtle.ConstantTimeCompare.
        let stored = user.account.password.as_bytes();
        let given = password.as_bytes();
        let mut diff = stored.len() ^ given.len();
        for i in 0..stored.len().max(given.len()) {
            diff |= usize::from(
                stored.get(i).copied().unwrap_or(0) ^ given.get(i).copied().unwrap_or(0),
            );
        }
        (diff == 0).then_some(user)
    }

    pub fn get_by_email(&self, email: &str) -> Option<Arc<MemoryUser>> {
        self.users
            .read()
            .unwrap()
            .get(&email.to_lowercase())
            .cloned()
    }

    pub fn get_all(&self) -> Vec<Arc<MemoryUser>> {
        self.users.read().unwrap().values().cloned().collect()
    }

    pub fn count(&self) -> i64 {
        self.users.read().unwrap().len() as i64
    }
}

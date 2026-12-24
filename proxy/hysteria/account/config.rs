//! Port of Go `proxy/hysteria/account/config.go`: MemoryAccount
//! (auth + VLESS-route port derived from a UUID auth) and the
//! Validator keyed by auth and by UUID with bytes 6..8 zeroed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub auth: String,
    pub user_level: u32,
}

impl Account {
    pub fn new(auth: &str) -> Self {
        Self {
            auth: auth.to_string(),
            user_level: 0,
        }
    }
    /// Go `AsAccount`.
    pub fn as_account(&self) -> MemoryAccount {
        MemoryAccount {
            auth: self.auth.clone(),
            vr: vr_from_auth(&self.auth),
        }
    }
}

fn vr_from_auth(auth: &str) -> u16 {
    match crate::common::uuid::Uuid::parse_str(auth) {
        Ok(id) => u16::from_be_bytes([id.as_bytes()[6], id.as_bytes()[7]]),
        Err(_) => 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryAccount {
    pub auth: String,
    pub vr: u16,
}

impl MemoryAccount {
    /// Go `Equals`.
    pub fn equals(&self, other: &MemoryAccount) -> bool {
        self.auth == other.auth
    }
    /// Go `ToProto`.
    pub fn to_proto(&self) -> Account {
        Account::new(&self.auth)
    }
}

/// Go `protocol.MemoryUser` as the hysteria server carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryUser {
    pub email: String,
    pub level: u32,
    pub account: MemoryAccount,
}

/// Go `account.Validator`.
#[derive(Default)]
pub struct Validator {
    inner: Mutex<ValidatorInner>,
}

#[derive(Default)]
struct ValidatorInner {
    users: HashMap<String, Arc<MemoryUser>>,
    ids: HashMap<[u8; 16], Arc<MemoryUser>>,
}

impl Validator {
    pub fn new() -> Self {
        Self::default()
    }
    /// Go `Add`.
    pub fn add(&self, user: MemoryUser) {
        let user = Arc::new(user);
        let mut inner = self.inner.lock().unwrap();
        inner.users.insert(user.account.auth.clone(), user.clone());
        if let Ok(id) = crate::common::uuid::Uuid::parse_str(&user.account.auth) {
            let mut key = *id.as_bytes();
            key[6] = 0;
            key[7] = 0;
            inner.ids.insert(key, user);
        }
    }
    /// Go `DelByEmail`.
    pub fn del_by_email(&self, email: &str) {
        let mut inner = self.inner.lock().unwrap();
        let auth = inner
            .users
            .values()
            .find(|u| u.email == email)
            .map(|u| u.account.auth.clone());
        if let Some(auth) = auth {
            inner.users.remove(&auth);
            if let Ok(id) = crate::common::uuid::Uuid::parse_str(&auth) {
                let mut key = *id.as_bytes();
                key[6] = 0;
                key[7] = 0;
                inner.ids.remove(&key);
            }
        }
    }
    /// Go `Get`: a UUID auth matches by ID with bytes 6..8 zeroed,
    /// and a differing VR yields a copy carrying the presented auth.
    pub fn get(&self, auth: &str) -> Option<Arc<MemoryUser>> {
        if let Ok(id) = crate::common::uuid::Uuid::parse_str(auth) {
            let user = self.get_by_id(id)?;
            let vr = u16::from_be_bytes([id.as_bytes()[6], id.as_bytes()[7]]);
            if user.account.vr != vr {
                return Some(Arc::new(MemoryUser {
                    email: user.email.clone(),
                    level: user.level,
                    account: MemoryAccount {
                        auth: auth.to_string(),
                        vr,
                    },
                }));
            }
            return Some(user);
        }
        self.inner.lock().unwrap().users.get(auth).cloned()
    }
    /// Go `GetByID`.
    pub fn get_by_id(&self, id: crate::common::uuid::Uuid) -> Option<Arc<MemoryUser>> {
        let mut key = *id.as_bytes();
        key[6] = 0;
        key[7] = 0;
        self.inner.lock().unwrap().ids.get(&key).cloned()
    }
    /// Go `GetByEmail`.
    pub fn get_by_email(&self, email: &str) -> Option<Arc<MemoryUser>> {
        self.inner
            .lock()
            .unwrap()
            .users
            .values()
            .find(|u| u.email == email)
            .cloned()
    }
    /// Go `GetAll`.
    pub fn get_all(&self) -> Vec<Arc<MemoryUser>> {
        self.inner.lock().unwrap().users.values().cloned().collect()
    }
    /// Go `GetCount`.
    pub fn get_count(&self) -> usize {
        self.inner.lock().unwrap().users.len()
    }
    /// Go `NotEmpty`.
    pub fn not_empty(&self) -> bool {
        !self.inner.lock().unwrap().users.is_empty()
    }
}

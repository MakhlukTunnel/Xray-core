use super::{config_pb::Account, protocol::hash_password};
use crate::common::{
    errors::{Error, Result},
    protocol::{User, user_pb},
};
use crate::proxy::UserManager;
use std::{collections::HashMap, sync::RwLock};

type Key = [u8; 56];

#[derive(Default)]
struct Accounts {
    users: HashMap<Key, User>,
    // Go indexes only named accounts for user management. Separate entries
    // may have the same key, in which case the last one handles new sessions.
    emails: HashMap<String, (Key, user_pb::User)>,
}

fn email_key(s: &str) -> String {
    // Go strings.ToLower maps one rune to one rune, including dotted I.
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap())
        .collect()
}

#[derive(Default)]
pub struct PasswordValidator {
    accounts: RwLock<Accounts>,
}

impl PasswordValidator {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_config(config: &super::config_pb::ServerConfig) -> Result<Self> {
        let validator = Self::new();
        for user in &config.users {
            validator.add_user(user.clone())?;
        }
        Ok(validator)
    }
    pub fn add_password(&self, password: &str) {
        self.accounts.write().unwrap().users.insert(
            hash_password(password),
            User::new(crate::common::uuid::Uuid::nil()),
        );
    }
    pub fn add(&self, password: &str) {
        self.add_password(password);
    }
    pub fn del(&self, password: &str) -> bool {
        let mut accounts = self.accounts.write().unwrap();
        let Some(user) = accounts.users.remove(&hash_password(password)) else {
            return false;
        };
        accounts.emails.remove(&email_key(&user.email));
        true
    }
    pub fn get_count(&self) -> usize {
        self.accounts.read().unwrap().emails.len()
    }
    pub fn get(&self, hash: &Key) -> Option<User> {
        self.accounts.read().unwrap().users.get(hash).cloned()
    }
    pub fn validate(&self, hash: &Key) -> bool {
        self.get(hash).is_some()
    }
}

impl UserManager for PasswordValidator {
    fn add_user(&self, mut user: user_pb::User) -> Result<()> {
        let account = Account::from_user(&user)?;
        let key = hash_password(&account.password);
        let identity = User::with_email(
            crate::common::uuid::Uuid::nil(),
            user.email.clone(),
            user.level,
        );
        let mut accounts = self.accounts.write().unwrap();
        if !user.email.is_empty() {
            let email = email_key(&user.email);
            if accounts.emails.contains_key(&email) {
                return Err(Error::Config(format!(
                    "User {} already exists.",
                    user.email
                )));
            }
            user.account = Some(account.typed());
            accounts.emails.insert(email, (key, user));
        }
        accounts.users.insert(key, identity);
        Ok(())
    }
    fn remove_user(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(Error::Config("Email must not be empty.".into()));
        }
        let mut accounts = self.accounts.write().unwrap();
        let (key, _) = accounts
            .emails
            .remove(&email_key(email))
            .ok_or_else(|| Error::NotFound(format!("User {email} not found.")))?;
        accounts.users.remove(&key);
        Ok(())
    }
    fn get_user(&self, email: &str) -> Option<user_pb::User> {
        self.accounts
            .read()
            .unwrap()
            .emails
            .get(&email_key(email))
            .map(|(_, u)| u.clone())
    }
    fn get_users(&self) -> Vec<user_pb::User> {
        self.accounts
            .read()
            .unwrap()
            .emails
            .values()
            .map(|(_, u)| u.clone())
            .collect()
    }
    fn get_users_count(&self) -> usize {
        self.get_count()
    }
}

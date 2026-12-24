use crate::common::errors::{Error, Result};
use crate::common::protocol::User;
use crate::common::uuid::Uuid;
use crate::common::uuid::process_uuid;
use std::collections::HashMap;
use std::sync::RwLock;

pub struct MemoryValidator {
    users: RwLock<HashMap<[u8; 16], User>>,
}

impl MemoryValidator {
    pub fn new() -> Self {
        Self {
            users: RwLock::new(HashMap::new()),
        }
    }
    pub fn add(&self, user: User) -> Result<()> {
        let normalized = process_uuid(*user.id.as_bytes());
        let mut guard = self
            .users
            .write()
            .map_err(|e| Error::Other(format!("Lock poisoned: {}", e)))?;
        guard.insert(normalized, user);
        Ok(())
    }
    pub fn get(&self, id: &Uuid) -> Option<User> {
        let normalized = process_uuid(*id.as_bytes());
        let guard = self.users.read().ok()?;
        guard.get(&normalized).cloned()
    }
    pub fn get_by_email(&self, email: &str) -> Option<User> {
        self.users
            .read()
            .ok()?
            .values()
            .find(|user| user.email == email)
            .cloned()
    }
    pub fn remove_by_email(&self, email: &str) -> Result<User> {
        if email.is_empty() {
            return Err(Error::Config("Email must not be empty.".into()));
        }
        let mut guard = self
            .users
            .write()
            .map_err(|e| Error::Other(format!("Lock poisoned: {e}")))?;
        let key = guard
            .iter()
            .find(|(_, user)| user.email == email)
            .map(|(key, _)| *key)
            .ok_or_else(|| Error::NotFound(format!("User {email} not found.")))?;
        Ok(guard.remove(&key).unwrap())
    }
    pub fn all(&self) -> Vec<User> {
        self.users
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }
    pub fn count(&self) -> usize {
        self.users.read().map(|g| g.len()).unwrap_or(0)
    }
    pub fn ids(&self) -> Vec<Uuid> {
        self.users
            .read()
            .map(|g| g.values().map(|u| u.id).collect())
            .unwrap_or_default()
    }
}

impl Default for MemoryValidator {
    fn default() -> Self {
        Self::new()
    }
}

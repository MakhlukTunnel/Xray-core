// Mirrors state.go: per-key captured-variable store with TTL.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub type Vars = HashMap<String, Vec<u8>>;

struct StateEntry {
    vars: Vars,
    expires_at: Option<Instant>,
}

pub struct StateStore {
    ttl: Duration,
    entries: Mutex<HashMap<String, StateEntry>>,
}

impl StateStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn get(&self, key: &str) -> Option<Vars> {
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.get(key)?;
        if let Some(expires_at) = entry.expires_at {
            if Instant::now() > expires_at {
                entries.remove(key);
                return None;
            }
        }
        Some(clone_vars(&entry.vars))
    }

    pub fn set(&self, key: &str, vars: &Vars) {
        // Go: expiresAt = now + ttl unconditionally; a zero ttl
        // therefore expires immediately on the next get.
        let expires_at = Instant::now().checked_add(self.ttl);
        self.entries.lock().unwrap().insert(
            key.to_string(),
            StateEntry {
                vars: clone_vars(vars),
                expires_at,
            },
        );
    }
}

pub fn clone_vars(vars: &Vars) -> Vars {
    vars.iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

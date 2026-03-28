use anyhow::Result;
use std::collections::HashMap;
use std::path::PathBuf;

use crate::crypto::Identity;

pub type ReadState = HashMap<String, HashMap<String, i64>>; // server_path -> channel -> last_read_ts

pub fn config_dir() -> PathBuf {
    dirs::home_dir()
        .expect("could not determine home directory")
        .join(".gittogether")
}

pub fn ensure_identity() -> Result<Identity> {
    let dir = config_dir();
    match Identity::load(&dir) {
        Ok(id) => Ok(id),
        Err(_) => {
            let id = Identity::generate();
            id.save(&dir)?;
            Ok(id)
        }
    }
}

pub fn load_identity() -> Result<Identity> {
    Identity::load(&config_dir())
}

pub fn load_read_state() -> ReadState {
    let path = config_dir().join("read-state.json");
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_read_state(state: &ReadState) {
    let path = config_dir().join("read-state.json");
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let _ = std::fs::write(path, json);
    }
}

pub fn mark_read(server_path: &str, channel: &str, ts: i64) {
    let mut state = load_read_state();
    let server = state.entry(server_path.to_string()).or_default();
    let current = server.entry(channel.to_string()).or_insert(0);
    if ts > *current {
        *current = ts;
    }
    save_read_state(&state);
}

pub fn last_read(server_path: &str, channel: &str) -> i64 {
    load_read_state()
        .get(server_path)
        .and_then(|s| s.get(channel))
        .copied()
        .unwrap_or(0)
}

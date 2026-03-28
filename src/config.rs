use anyhow::Result;
use std::path::PathBuf;

use crate::crypto::Identity;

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

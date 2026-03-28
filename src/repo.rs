use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use x25519_dalek::PublicKey;

use crate::crypto::{self, Identity};
use crate::model::{ChannelMeta, DeleteEvent, EditEvent, Message, ServerMeta};

fn parse_github_owner_repo(url: &str) -> Option<String> {
    // Handle SSH: git@github.com:Owner/Repo.git
    if let Some(rest) = url.strip_prefix("git@github.com:") {
        return Some(rest.trim_end_matches(".git").to_string());
    }
    // Handle HTTPS: https://github.com/Owner/Repo.git
    if let Some(rest) = url.strip_prefix("https://github.com/") {
        return Some(rest.trim_end_matches(".git").to_string());
    }
    None
}

pub struct Repo {
    pub path: PathBuf,
}

/// Validate a name (server name, channel name) to prevent path traversal.
fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("name cannot be empty");
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.starts_with('.') {
        bail!("invalid name '{}' — must not contain /, \\, .., or start with .", name);
    }
    if name.len() > 64 {
        bail!("name too long (max 64 chars)");
    }
    if !name.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_') {
        bail!("name '{}' contains invalid characters — use a-z, 0-9, -, _ only", name);
    }
    Ok(())
}

impl Repo {
    pub fn open(path: &Path) -> Result<Self> {
        if !path.join(".gittogether").exists() {
            bail!("not a gittogether server (no .gittogether/ directory)");
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Walk up from CWD to find a gittogether repo.
    pub fn open_cwd() -> Result<Self> {
        let mut dir = std::env::current_dir()?;
        loop {
            if dir.join(".gittogether").exists() {
                return Self::open(&dir);
            }
            if !dir.pop() {
                bail!("not inside a gittogether server — run this from inside a server directory");
            }
        }
    }

    /// Initialize a new server: git init + directory structure + #general channel.
    pub fn init(path: &Path, name: &str, identity: &Identity) -> Result<Self> {
        validate_name(name)?;
        std::fs::create_dir_all(path)?;

        git_at(path, &["init", "-b", "main"])?;

        // Directory structure
        let gc = path.join(".gittogether");
        std::fs::create_dir_all(gc.join("keys/members"))?;
        std::fs::create_dir_all(gc.join("keys/channels"))?;

        // Server metadata (plaintext — server name isn't secret)
        let meta = ServerMeta {
            name: name.to_string(),
            protocol_version: 1,
            created: chrono::Utc::now().to_rfc3339(),
        };
        std::fs::write(gc.join("server.json"), serde_json::to_string_pretty(&meta)?)?;

        // Our public key (X25519 + Ed25519 signing key)
        let fp = identity.fingerprint();
        let signing_hex = identity.signing_public_hex();
        let pub_content = if signing_hex.is_empty() {
            identity.public_key_hex()
        } else {
            format!("{}\n{}", identity.public_key_hex(), signing_hex)
        };
        std::fs::write(
            gc.join(format!("keys/members/{}.pub", fp)),
            pub_content,
        )?;

        // Create #general
        let repo = Self {
            path: path.to_path_buf(),
        };
        repo.create_channel("general", identity)?;

        // Initial commit
        git_at(path, &["add", "-A"])?;
        git_at(path, &["commit", "-m", "Initialize gittogether server"])?;

        Ok(repo)
    }

    /// Create a new channel with a fresh symmetric key.
    pub fn create_channel(&self, name: &str, identity: &Identity) -> Result<()> {
        validate_name(name)?;
        let channel_dir = self.path.join("channels").join(name);
        std::fs::create_dir_all(channel_dir.join("messages"))?;

        let meta = ChannelMeta {
            name: name.to_string(),
            topic: None,
            created: chrono::Utc::now().to_rfc3339(),
            default_ttl: None,
        };
        std::fs::write(
            channel_dir.join("meta.json"),
            serde_json::to_string_pretty(&meta)?,
        )?;

        // Generate and distribute channel key
        let channel_key = crypto::generate_channel_key();
        let members = self.list_member_pubkeys()?;
        let keys_dir = self.path.join(".gittogether/keys/channels").join(name);
        std::fs::create_dir_all(&keys_dir)?;

        for (fp, pubkey) in &members {
            let sealed = crypto::seal_for_recipient(&channel_key, pubkey)?;
            std::fs::write(keys_dir.join(format!("{}.key.enc", fp)), sealed)?;
        }

        // If no members yet (during init, before our key is written),
        // encrypt to ourselves directly.
        if members.is_empty() {
            let sealed = crypto::seal_for_recipient(&channel_key, &identity.public)?;
            let fp = identity.fingerprint();
            std::fs::write(keys_dir.join(format!("{}.key.enc", fp)), sealed)?;
        }

        Ok(())
    }

    /// Read all member public keys from .gittogether/keys/members/*.pub
    /// The .pub file may have two lines: first is X25519, second is Ed25519 signing key.
    /// This method returns only the X25519 key (first line).
    pub fn list_member_pubkeys(&self) -> Result<Vec<(String, PublicKey)>> {
        let dir = self.path.join(".gittogether/keys/members");
        let mut members = Vec::new();

        if !dir.exists() {
            return Ok(members);
        }

        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("pub") {
                let fp = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let content = std::fs::read_to_string(&path)?;
                // First line is the X25519 public key
                let x25519_hex = content.lines().next().unwrap_or("").trim();
                match Identity::public_key_from_hex(x25519_hex) {
                    Ok(pk) => members.push((fp, pk)),
                    Err(e) => eprintln!("warning: bad pubkey {}: {}", path.display(), e),
                }
            }
        }

        Ok(members)
    }

    /// Load Ed25519 signing public keys from .gittogether/keys/members/*.pub
    /// Returns fingerprint -> ed25519_pubkey_hex for members that have a signing key.
    pub fn load_signing_keys(&self) -> Result<HashMap<String, String>> {
        let dir = self.path.join(".gittogether/keys/members");
        let mut keys = HashMap::new();

        if !dir.exists() {
            return Ok(keys);
        }

        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("pub") {
                let fp = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let content = std::fs::read_to_string(&path)?;
                let lines: Vec<&str> = content.lines().collect();
                if lines.len() >= 2 {
                    keys.insert(fp, lines[1].trim().to_string());
                }
            }
        }

        Ok(keys)
    }

    /// Decrypt the channel key using our identity.
    pub fn load_channel_key(&self, channel: &str, identity: &Identity) -> Result<[u8; 32]> {
        let fp = identity.fingerprint();
        let key_path = self
            .path
            .join(".gittogether/keys/channels")
            .join(channel)
            .join(format!("{}.key.enc", fp));

        let sealed = std::fs::read(&key_path).with_context(|| {
            format!(
                "no key for #{} — you may not have access (looked for {})",
                channel,
                key_path.display()
            )
        })?;

        let key_bytes = crypto::open_sealed(&sealed, &identity.secret())?;
        key_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("channel key wrong length"))
    }

    /// List channel names.
    pub fn list_channels(&self) -> Result<Vec<String>> {
        let dir = self.path.join("channels");
        let mut channels = Vec::new();

        if !dir.exists() {
            return Ok(channels);
        }

        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    channels.push(name.to_string());
                }
            }
        }

        channels.sort();
        Ok(channels)
    }

    /// List all .msg.enc files in a channel, sorted by filename (= by timestamp).
    pub fn list_message_files(&self, channel: &str) -> Result<Vec<PathBuf>> {
        let msgs_dir = self.path.join("channels").join(channel).join("messages");
        let mut files = Vec::new();

        if !msgs_dir.exists() {
            return Ok(files);
        }

        // Walk date directories
        let mut date_dirs: Vec<_> = std::fs::read_dir(&msgs_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .collect();
        date_dirs.sort_by_key(|e| e.file_name());

        for date_entry in date_dirs {
            let mut msg_files: Vec<PathBuf> = std::fs::read_dir(date_entry.path())?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.to_str()
                        .map(|s| s.ends_with(".msg.enc"))
                        .unwrap_or(false)
                })
                .collect();
            msg_files.sort();
            files.extend(msg_files);
        }

        Ok(files)
    }

    /// List all .edit.enc files in a channel, sorted by filename.
    pub fn list_edit_files(&self, channel: &str) -> Result<Vec<PathBuf>> {
        self.list_event_files_by_ext(channel, ".edit.enc")
    }

    /// List all .del.enc files in a channel, sorted by filename.
    pub fn list_delete_files(&self, channel: &str) -> Result<Vec<PathBuf>> {
        self.list_event_files_by_ext(channel, ".del.enc")
    }

    fn list_event_files_by_ext(&self, channel: &str, ext: &str) -> Result<Vec<PathBuf>> {
        let msgs_dir = self.path.join("channels").join(channel).join("messages");
        let mut files = Vec::new();

        if !msgs_dir.exists() {
            return Ok(files);
        }

        let mut date_dirs: Vec<_> = std::fs::read_dir(&msgs_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .collect();
        date_dirs.sort_by_key(|e| e.file_name());

        for date_entry in date_dirs {
            let mut event_files: Vec<PathBuf> = std::fs::read_dir(date_entry.path())?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.to_str()
                        .map(|s| s.ends_with(ext))
                        .unwrap_or(false)
                })
                .collect();
            event_files.sort();
            files.extend(event_files);
        }

        Ok(files)
    }

    /// Load channel metadata from meta.json.
    pub fn load_channel_meta(&self, channel: &str) -> Result<ChannelMeta> {
        let meta_path = self.path.join("channels").join(channel).join("meta.json");
        let data = std::fs::read_to_string(&meta_path)
            .with_context(|| format!("failed to read meta.json for #{}", channel))?;
        let meta: ChannelMeta = serde_json::from_str(&data)?;
        Ok(meta)
    }

    /// Save channel metadata to meta.json.
    pub fn save_channel_meta(&self, channel: &str, meta: &ChannelMeta) -> Result<()> {
        let meta_path = self.path.join("channels").join(channel).join("meta.json");
        std::fs::write(&meta_path, serde_json::to_string_pretty(meta)?)?;
        Ok(())
    }

    /// Encrypt and write a message to the channel. Returns the file path.
    /// If `ttl` is None, falls back to the channel's default_ttl from meta.json.
    pub fn write_message(
        &self,
        channel: &str,
        content: &str,
        identity: &Identity,
        channel_key: &[u8; 32],
        ttl: Option<u32>,
    ) -> Result<PathBuf> {
        let now = chrono::Utc::now();
        let ts = now.timestamp_millis();
        let fp = identity.fingerprint();
        let nonce = crypto::random_nonce_hex(2);

        // Resolve effective TTL: explicit > channel default > none
        let effective_ttl = match ttl {
            Some(t) => Some(t),
            None => self
                .load_channel_meta(channel)
                .ok()
                .and_then(|m| m.default_ttl),
        };

        // Create message without signature first, serialize, sign, then add sig
        let mut msg = Message {
            v: 1,
            id: format!("msg_{}", ts),
            author: fp.clone(),
            ts,
            content: content.to_string(),
            reply_to: None,
            ttl: effective_ttl,
            sig: None,
        };

        // Sign the JSON bytes (without sig field)
        let json_for_signing = serde_json::to_vec(&msg)?;
        let sig_hex = identity.sign(&json_for_signing)?;
        msg.sig = Some(sig_hex);

        // Re-serialize with sig included, then encrypt
        let json = serde_json::to_vec(&msg)?;
        let encrypted = crypto::encrypt_message(&json, channel_key)?;

        let date_str = now.format("%Y-%m-%d").to_string();
        let date_dir = self
            .path
            .join("channels")
            .join(channel)
            .join("messages")
            .join(&date_str);
        std::fs::create_dir_all(&date_dir)?;

        // Encode expiry timestamp in filename if TTL is set
        let filename = if let Some(days) = effective_ttl {
            let expiry_ms = ts + (days as i64) * 86_400_000;
            format!("{}-{}-{}-exp{}.msg.enc", ts, fp, nonce, expiry_ms)
        } else {
            format!("{}-{}-{}.msg.enc", ts, fp, nonce)
        };
        let file_path = date_dir.join(&filename);
        std::fs::write(&file_path, encrypted)?;

        Ok(file_path)
    }

    /// Write an edit event for an existing message. Only the original author can edit.
    pub fn edit_message(
        &self,
        channel: &str,
        msg_id: &str,
        new_content: &str,
        identity: &Identity,
        channel_key: &[u8; 32],
    ) -> Result<PathBuf> {
        // Verify the caller is the original author
        let original = self.find_message_by_id(channel, msg_id, channel_key)?;
        let fp = identity.fingerprint();
        if original.author != fp {
            bail!("only the original author can edit a message");
        }

        let now = chrono::Utc::now();
        let ts = now.timestamp_millis();
        let nonce = crypto::random_nonce_hex(2);

        let event = EditEvent {
            v: 1,
            target: msg_id.to_string(),
            author: fp.clone(),
            ts,
            new_content: new_content.to_string(),
        };

        let json = serde_json::to_vec(&event)?;
        let encrypted = crypto::encrypt_message(&json, channel_key)?;

        let date_str = now.format("%Y-%m-%d").to_string();
        let date_dir = self
            .path
            .join("channels")
            .join(channel)
            .join("messages")
            .join(&date_str);
        std::fs::create_dir_all(&date_dir)?;

        let filename = format!("{}-{}-{}.edit.enc", ts, fp, nonce);
        let file_path = date_dir.join(&filename);
        std::fs::write(&file_path, encrypted)?;

        Ok(file_path)
    }

    /// Write a delete tombstone for an existing message.
    /// The original author or the admin (first member alphabetically) can delete.
    pub fn delete_message(
        &self,
        channel: &str,
        msg_id: &str,
        identity: &Identity,
        channel_key: &[u8; 32],
    ) -> Result<PathBuf> {
        // Verify the caller is the original author or admin
        let original = self.find_message_by_id(channel, msg_id, channel_key)?;
        let fp = identity.fingerprint();
        let is_author = original.author == fp;
        let is_admin = self.is_admin(&fp)?;
        if !is_author && !is_admin {
            bail!("only the original author or an admin can delete a message");
        }

        let now = chrono::Utc::now();
        let ts = now.timestamp_millis();
        let nonce = crypto::random_nonce_hex(2);

        let event = DeleteEvent {
            v: 1,
            target: msg_id.to_string(),
            author: fp.clone(),
            ts,
        };

        let json = serde_json::to_vec(&event)?;
        let encrypted = crypto::encrypt_message(&json, channel_key)?;

        let date_str = now.format("%Y-%m-%d").to_string();
        let date_dir = self
            .path
            .join("channels")
            .join(channel)
            .join("messages")
            .join(&date_str);
        std::fs::create_dir_all(&date_dir)?;

        let filename = format!("{}-{}-{}.del.enc", ts, fp, nonce);
        let file_path = date_dir.join(&filename);
        std::fs::write(&file_path, encrypted)?;

        Ok(file_path)
    }

    /// Find a message by its ID across all date directories.
    fn find_message_by_id(
        &self,
        channel: &str,
        msg_id: &str,
        channel_key: &[u8; 32],
    ) -> Result<Message> {
        let files = self.list_message_files(channel)?;
        for path in &files {
            if let Ok(msg) = self.read_message(path, channel_key) {
                if msg.id == msg_id {
                    return Ok(msg);
                }
            }
        }
        bail!("message {} not found in #{}", msg_id, channel)
    }

    /// Check if a fingerprint is the admin (first member alphabetically).
    fn is_admin(&self, fingerprint: &str) -> Result<bool> {
        let members = self.list_member_pubkeys()?;
        if members.is_empty() {
            return Ok(false);
        }
        let mut fps: Vec<&str> = members.iter().map(|(fp, _)| fp.as_str()).collect();
        fps.sort();
        Ok(fps.first().map(|f| *f == fingerprint).unwrap_or(false))
    }

    /// Delete expired messages from all channels. Returns count of deleted files.
    pub fn cleanup_expired(&self) -> Result<usize> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut deleted = 0;

        for channel in &self.list_channels()? {
            let files = self.list_message_files(channel)?;
            for path in files {
                if let Some(exp) = extract_expiry(&path) {
                    if exp <= now_ms {
                        std::fs::remove_file(&path)?;
                        deleted += 1;
                    }
                }
            }
        }
        Ok(deleted)
    }

    /// Decrypt and parse a single message file. Verifies signature if present.
    pub fn read_message(&self, path: &Path, channel_key: &[u8; 32]) -> Result<Message> {
        let encrypted = std::fs::read(path)?;
        let json = crypto::decrypt_message(&encrypted, channel_key)?;
        let msg: Message = serde_json::from_slice(&json)?;

        // Best-effort signature verification
        if let Some(ref sig_hex) = msg.sig {
            let signing_keys = self.load_signing_keys().unwrap_or_default();
            if let Some(pubkey_hex) = signing_keys.get(&msg.author) {
                // Re-serialize without sig to get the signed payload
                let mut unsigned = msg.clone();
                unsigned.sig = None;
                let json_for_verify = serde_json::to_vec(&unsigned)?;
                match crypto::verify_signature(&json_for_verify, sig_hex, pubkey_hex) {
                    Ok(true) => {} // valid signature
                    Ok(false) => {
                        eprintln!(
                            "warning: invalid signature on message {} from {}",
                            msg.id, msg.author
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "warning: could not verify signature on message {} from {}: {}",
                            msg.id, msg.author, e
                        );
                    }
                }
            }
            // If we don't have the signing key for this author, skip verification silently
        }

        Ok(msg)
    }

    /// Read the N most recent messages from a channel.
    /// Applies edit and delete events to reconstruct the current state.
    pub fn read_messages(
        &self,
        channel: &str,
        channel_key: &[u8; 32],
        limit: usize,
    ) -> Result<Vec<Message>> {
        let files = self.list_message_files(channel)?;
        let start = files.len().saturating_sub(limit);

        // Load edits: msg_id -> (timestamp, new_content) keeping only the latest edit
        let edit_files = self.list_edit_files(channel)?;
        let mut edits: HashMap<String, (i64, String)> = HashMap::new();
        for path in &edit_files {
            if let Ok(data) = std::fs::read(path) {
                if let Ok(json) = crypto::decrypt_message(&data, channel_key) {
                    if let Ok(edit) = serde_json::from_slice::<EditEvent>(&json) {
                        let replace = match edits.get(&edit.target) {
                            Some((prev_ts, _)) => edit.ts > *prev_ts,
                            None => true,
                        };
                        if replace {
                            edits.insert(edit.target.clone(), (edit.ts, edit.new_content.clone()));
                        }
                    }
                }
            }
        }

        // Load deletes: set of deleted msg_ids
        let del_files = self.list_delete_files(channel)?;
        let mut deleted: HashSet<String> = HashSet::new();
        for path in &del_files {
            if let Ok(data) = std::fs::read(path) {
                if let Ok(json) = crypto::decrypt_message(&data, channel_key) {
                    if let Ok(del) = serde_json::from_slice::<DeleteEvent>(&json) {
                        deleted.insert(del.target);
                    }
                }
            }
        }

        // Build messages with edits applied, skipping deleted
        let mut messages = Vec::new();
        for path in &files[start..] {
            match self.read_message(path, channel_key) {
                Ok(mut msg) => {
                    if deleted.contains(&msg.id) {
                        continue;
                    }
                    if let Some((_ts, ref new_content)) = edits.get(&msg.id) {
                        msg.content = new_content.clone();
                    }
                    messages.push(msg);
                }
                Err(e) => eprintln!("warning: skipping {}: {}", path.display(), e),
            }
        }

        Ok(messages)
    }

    /// Add a new member: store their pubkey and encrypt all channel keys for them.
    /// If `signing_pubkey_hex` is provided, the .pub file will contain both keys.
    pub fn add_member(
        &self,
        member_pubkey: &PublicKey,
        own_identity: &Identity,
    ) -> Result<String> {
        self.add_member_with_signing(member_pubkey, own_identity, None)
    }

    /// Add a new member with an optional Ed25519 signing public key.
    pub fn add_member_with_signing(
        &self,
        member_pubkey: &PublicKey,
        own_identity: &Identity,
        signing_pubkey_hex: Option<&str>,
    ) -> Result<String> {
        let fp = crypto::fingerprint_of(member_pubkey);

        // Store public key (with optional signing key on second line)
        let members_dir = self.path.join(".gittogether/keys/members");
        std::fs::create_dir_all(&members_dir)?;
        let pub_content = match signing_pubkey_hex {
            Some(spk) => format!("{}\n{}", hex::encode(member_pubkey.as_bytes()), spk),
            None => hex::encode(member_pubkey.as_bytes()),
        };
        std::fs::write(
            members_dir.join(format!("{}.pub", fp)),
            pub_content,
        )?;

        // Encrypt channel keys for new member
        let channels = self.list_channels()?;
        for channel in &channels {
            match self.load_channel_key(channel, own_identity) {
                Ok(channel_key) => {
                    let sealed = crypto::seal_for_recipient(&channel_key, member_pubkey)?;
                    let keys_dir = self.path.join(".gittogether/keys/channels").join(channel);
                    std::fs::create_dir_all(&keys_dir)?;
                    std::fs::write(keys_dir.join(format!("{}.key.enc", fp)), sealed)?;
                }
                Err(e) => {
                    eprintln!("warning: couldn't share #{} key: {}", channel, e);
                }
            }
        }

        Ok(fp)
    }

    /// Remove a member and rotate all channel keys (forward secrecy on removal).
    pub fn remove_member(&self, fingerprint: &str, _own_identity: &Identity) -> Result<()> {
        // Delete their public key
        let pubkey_path = self
            .path
            .join(format!(".gittogether/keys/members/{}.pub", fingerprint));
        if pubkey_path.exists() {
            std::fs::remove_file(&pubkey_path)?;
        }

        // Delete their GitHub metadata if present
        let github_path = self
            .path
            .join(format!(".gittogether/members/{}.github", fingerprint));
        if github_path.exists() {
            std::fs::remove_file(&github_path)?;
        }

        // Rotate every channel key: generate new key, re-encrypt for remaining members
        let remaining = self.list_member_pubkeys()?;
        let channels = self.list_channels()?;

        for channel in &channels {
            let keys_dir = self.path.join(".gittogether/keys/channels").join(channel);

            // Delete the removed member's key file
            let removed_key = keys_dir.join(format!("{}.key.enc", fingerprint));
            if removed_key.exists() {
                std::fs::remove_file(&removed_key)?;
            }

            // Generate fresh channel key
            let new_key = crypto::generate_channel_key();

            // Re-encrypt for all remaining members
            for (fp, pubkey) in &remaining {
                let sealed = crypto::seal_for_recipient(&new_key, pubkey)?;
                std::fs::write(keys_dir.join(format!("{}.key.enc", fp)), sealed)?;
            }
        }

        Ok(())
    }

    /// Add a member by GitHub username: fetch SSH keys, convert, encrypt.
    pub fn invite_github_user(&self, username: &str, own_identity: &Identity) -> Result<String> {
        // Fetch SSH keys from GitHub
        let url = format!("https://github.com/{}.keys", username);
        let output = std::process::Command::new("curl")
            .args(["-fsSL", &url])
            .output()
            .context("failed to fetch GitHub SSH keys")?;

        if !output.status.success() {
            bail!("could not fetch keys for @{} — check the username", username);
        }

        let keys_text = String::from_utf8_lossy(&output.stdout);
        if keys_text.trim().is_empty() {
            bail!("@{} has no public SSH keys on GitHub", username);
        }

        // Find an Ed25519 key
        let ed25519_line = keys_text
            .lines()
            .find(|l| l.starts_with("ssh-ed25519"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "@{} has no Ed25519 SSH key — they need to add one at github.com/settings/keys",
                    username
                )
            })?;

        // Parse and convert
        let ed25519_pub = crypto::parse_ssh_ed25519(ed25519_line)?;
        let x25519_pub = crypto::ed25519_pubkey_to_x25519(&ed25519_pub);

        // Add as member (reuses existing add_member logic)
        let fp = self.add_member(&x25519_pub, own_identity)?;

        // Store GitHub username mapping
        let meta_dir = self.path.join(".gittogether/members");
        std::fs::create_dir_all(&meta_dir)?;
        std::fs::write(meta_dir.join(format!("{}.github", fp)), username)?;

        // Try to add as GitHub collaborator
        let repo_url = self.git(&["remote", "get-url", "origin"]).unwrap_or_default();
        if !repo_url.is_empty() {
            if let Some(owner_repo) = parse_github_owner_repo(&repo_url) {
                let _ = std::process::Command::new("gh")
                    .args([
                        "api",
                        "--method",
                        "PUT",
                        &format!("/repos/{}/collaborators/{}", owner_repo, username),
                        "-f",
                        "permission=push",
                    ])
                    .output();
            }
        }

        Ok(fp)
    }

    /// Write our pubkey to the pending directory for admin approval.
    pub fn submit_pending_join(&self, identity: &Identity) -> Result<()> {
        let fp = identity.fingerprint();
        let pending_dir = self.path.join(".gittogether/pending");
        std::fs::create_dir_all(&pending_dir)?;
        let signing_hex = identity.signing_public_hex();
        let pub_content = if signing_hex.is_empty() {
            identity.public_key_hex()
        } else {
            format!("{}\n{}", identity.public_key_hex(), signing_hex)
        };
        std::fs::write(
            pending_dir.join(format!("{}.pub", fp)),
            pub_content,
        )?;

        // Try to commit and push
        self.git(&["add", "-A"])?;
        let status = self.git(&["status", "--porcelain"])?;
        if !status.trim().is_empty() {
            self.git(&["commit", "-m", &format!("[gt] join-request {}", fp)])?;
            // Best effort push — may fail if not a collaborator
            let _ = self.git(&["push"]);
        }

        Ok(())
    }

    /// List pending join requests
    pub fn list_pending(&self) -> Result<Vec<(String, PublicKey)>> {
        let dir = self.path.join(".gittogether/pending");
        let mut pending = Vec::new();
        if !dir.exists() {
            return Ok(pending);
        }

        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("pub") {
                let fp = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let hex_str = std::fs::read_to_string(&path)?;
                if let Ok(pk) = Identity::public_key_from_hex(&hex_str) {
                    pending.push((fp, pk));
                }
            }
        }
        Ok(pending)
    }

    /// Approve a pending member: move from pending to members, encrypt keys.
    pub fn approve_pending(&self, fingerprint: &str, own_identity: &Identity) -> Result<()> {
        let pending_path = self
            .path
            .join(format!(".gittogether/pending/{}.pub", fingerprint));
        let content = std::fs::read_to_string(&pending_path)
            .with_context(|| format!("no pending request for {}", fingerprint))?;
        let lines: Vec<&str> = content.lines().collect();
        let pubkey = Identity::public_key_from_hex(lines[0])?;
        let signing_hex = lines.get(1).map(|s| s.trim().to_string());

        self.add_member_with_signing(&pubkey, own_identity, signing_hex.as_deref())?;
        std::fs::remove_file(&pending_path)?;

        self.commit_and_push(&format!("[gt] member:approve {}", fingerprint))?;
        Ok(())
    }

    /// Load server metadata.
    pub fn server_name(&self) -> Result<String> {
        let meta_path = self.path.join(".gittogether/server.json");
        let data = std::fs::read_to_string(&meta_path)?;
        let meta: ServerMeta = serde_json::from_str(&data)?;
        Ok(meta.name)
    }

    // --- Git operations (shell out to git) ---

    pub fn git(&self, args: &[&str]) -> Result<String> {
        git_at(&self.path, args)
    }

    pub fn pull(&self) -> Result<()> {
        let remotes = self.git(&["remote"])?;
        if remotes.trim().is_empty() {
            return Ok(());
        }
        self.git(&["pull", "--rebase", "--autostash"])?;
        Ok(())
    }

    /// Stage all changes, commit, and push with conflict retry.
    pub fn commit_and_push(&self, message: &str) -> Result<()> {
        self.git(&["add", "-A"])?;

        let status = self.git(&["status", "--porcelain"])?;
        if status.trim().is_empty() {
            return Ok(());
        }

        self.git(&["commit", "-m", message])?;

        // Push with retry for concurrent writers
        let remotes = self.git(&["remote"])?;
        if remotes.trim().is_empty() {
            return Ok(());
        }

        for attempt in 0..5u32 {
            match self.git(&["push"]) {
                Ok(_) => return Ok(()),
                Err(_) if attempt < 4 => {
                    self.git(&["pull", "--rebase", "--autostash"])?;
                }
                Err(e) => return Err(e.context("push failed after 5 retries")),
            }
        }

        Ok(())
    }
}

fn git_at(path: &Path, args: &[&str]) -> Result<String> {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(path)
        .output()
        .with_context(|| format!("failed to run: git {}", args.join(" ")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Extract expiry timestamp (milliseconds) from a filename containing `-exp<timestamp>`.
/// Returns None if the filename has no expiry marker.
fn extract_expiry(path: &Path) -> Option<i64> {
    let name = path.file_name()?.to_str()?;
    let exp_pos = name.find("-exp")?;
    let after_exp = &name[exp_pos + 4..]; // skip "-exp"
    // Take digits until we hit a non-digit (e.g. ".msg.enc")
    let digits: String = after_exp.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().ok()
}

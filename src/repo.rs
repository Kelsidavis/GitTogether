use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use x25519_dalek::PublicKey;

use crate::crypto::{self, Identity};
use crate::model::{ChannelMeta, Message, ServerMeta};

pub struct Repo {
    pub path: PathBuf,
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

        // Our public key
        let fp = identity.fingerprint();
        std::fs::write(
            gc.join(format!("keys/members/{}.pub", fp)),
            identity.public_key_hex(),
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
        let channel_dir = self.path.join("channels").join(name);
        std::fs::create_dir_all(channel_dir.join("messages"))?;

        let meta = ChannelMeta {
            name: name.to_string(),
            topic: None,
            created: chrono::Utc::now().to_rfc3339(),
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
                let hex_str = std::fs::read_to_string(&path)?;
                match Identity::public_key_from_hex(&hex_str) {
                    Ok(pk) => members.push((fp, pk)),
                    Err(e) => eprintln!("warning: bad pubkey {}: {}", path.display(), e),
                }
            }
        }

        Ok(members)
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

    /// Encrypt and write a message to the channel. Returns the file path.
    pub fn write_message(
        &self,
        channel: &str,
        content: &str,
        identity: &Identity,
        channel_key: &[u8; 32],
    ) -> Result<PathBuf> {
        let now = chrono::Utc::now();
        let ts = now.timestamp_millis();
        let fp = identity.fingerprint();
        let nonce = crypto::random_nonce_hex(2);

        let msg = Message {
            v: 1,
            id: format!("msg_{}", ts),
            author: fp.clone(),
            ts,
            content: content.to_string(),
            reply_to: None,
        };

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

        let filename = format!("{}-{}-{}.msg.enc", ts, fp, nonce);
        let file_path = date_dir.join(&filename);
        std::fs::write(&file_path, encrypted)?;

        Ok(file_path)
    }

    /// Decrypt and parse a single message file.
    pub fn read_message(&self, path: &Path, channel_key: &[u8; 32]) -> Result<Message> {
        let encrypted = std::fs::read(path)?;
        let json = crypto::decrypt_message(&encrypted, channel_key)?;
        let msg: Message = serde_json::from_slice(&json)?;
        Ok(msg)
    }

    /// Read the N most recent messages from a channel.
    pub fn read_messages(
        &self,
        channel: &str,
        channel_key: &[u8; 32],
        limit: usize,
    ) -> Result<Vec<Message>> {
        let files = self.list_message_files(channel)?;
        let start = files.len().saturating_sub(limit);

        let mut messages = Vec::new();
        for path in &files[start..] {
            match self.read_message(path, channel_key) {
                Ok(msg) => messages.push(msg),
                Err(e) => eprintln!("warning: skipping {}: {}", path.display(), e),
            }
        }

        Ok(messages)
    }

    /// Add a new member: store their pubkey and encrypt all channel keys for them.
    pub fn add_member(
        &self,
        member_pubkey: &PublicKey,
        own_identity: &Identity,
    ) -> Result<String> {
        let fp = crypto::fingerprint_of(member_pubkey);

        // Store public key
        let members_dir = self.path.join(".gittogether/keys/members");
        std::fs::create_dir_all(&members_dir)?;
        std::fs::write(
            members_dir.join(format!("{}.pub", fp)),
            hex::encode(member_pubkey.as_bytes()),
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

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use colored::Colorize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

mod config;
mod crypto;
mod model;
mod repo;
mod web;

#[derive(Parser)]
#[command(name = "gittogether", version, about = "Encrypted chat over git repositories")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the setup GUI in your browser
    Setup,

    /// Show or create your identity keypair
    Identity,

    /// Create a new server
    Init {
        /// Server name (also used as directory name)
        name: String,
    },

    /// Join a server by cloning its repository
    Clone {
        /// Git repository URL
        url: String,
        /// Local directory name
        #[arg(short, long)]
        dir: Option<String>,
    },

    /// List channels in this server
    Channels,

    /// Manage channels
    Channel {
        #[command(subcommand)]
        action: ChannelAction,
    },

    /// Send a message
    Send {
        /// Channel name
        channel: String,
        /// Message text
        message: String,
        /// Message expires after N days
        #[arg(long)]
        ttl: Option<u32>,
    },

    /// Read recent messages
    Read {
        /// Channel name
        channel: String,
        /// Number of messages to show
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
    },

    /// Watch a channel for new messages
    Watch {
        /// Channel name
        channel: String,
    },

    /// Invite a member by @github-username or public key
    Invite {
        /// @github-username, hex-encoded public key, or path to a .pub file
        pubkey: String,
    },

    /// Remove expired messages
    Cleanup,

    /// Show or verify an invite PIN for a channel
    Pin {
        /// Channel name
        channel: String,
        /// Verify a PIN instead of generating one
        #[arg(long)]
        verify: Option<String>,
    },

    /// Remove a member and rotate all channel keys
    Kick {
        /// Member fingerprint to remove
        fingerprint: String,
    },

    /// Export your identity for backup
    #[command(name = "export-key")]
    ExportKey,

    /// List server members
    Members,

    /// Edit a message
    Edit {
        /// Channel name
        channel: String,
        /// Message ID (e.g. msg_1711627381123)
        #[arg(name = "msg-id")]
        msg_id: String,
        /// New content
        content: String,
    },

    /// Delete a message
    Delete {
        /// Channel name
        channel: String,
        /// Message ID (e.g. msg_1711627381123)
        #[arg(name = "msg-id")]
        msg_id: String,
    },

    /// Search messages
    Search {
        /// Search query
        query: String,
        /// Limit to a specific channel
        #[arg(short, long)]
        channel: Option<String>,
        /// Maximum results
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum ChannelAction {
    /// Create a new channel
    Create { name: String },
    /// Set default TTL (days) for a channel. 0 to disable.
    SetTtl {
        /// Channel name
        channel: String,
        /// TTL in days (0 to disable)
        days: u32,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("{} {:#}", "error:".red().bold(), e);
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        None | Some(Commands::Setup) => web::run(std::env::current_dir()?),
        Some(Commands::Identity) => cmd_identity(),
        Some(Commands::Init { name }) => cmd_init(&name),
        Some(Commands::Clone { url, dir }) => cmd_clone(&url, dir.as_deref()),
        Some(Commands::Channels) => cmd_channels(),
        Some(Commands::Channel { action }) => match action {
            ChannelAction::Create { name } => cmd_channel_create(&name),
            ChannelAction::SetTtl { channel, days } => cmd_channel_set_ttl(&channel, days),
        },
        Some(Commands::Send { channel, message, ttl }) => cmd_send(&channel, &message, ttl),
        Some(Commands::Read { channel, limit }) => cmd_read(&channel, limit),
        Some(Commands::Edit { channel, msg_id, content }) => cmd_edit(&channel, &msg_id, &content),
        Some(Commands::Delete { channel, msg_id }) => cmd_delete(&channel, &msg_id),
        Some(Commands::Watch { channel }) => cmd_watch(&channel),
        Some(Commands::Cleanup) => cmd_cleanup(),
        Some(Commands::Pin { channel, verify }) => cmd_pin(&channel, verify.as_deref()),
        Some(Commands::Invite { pubkey }) => cmd_invite(&pubkey),
        Some(Commands::Kick { fingerprint }) => cmd_kick(&fingerprint),
        Some(Commands::ExportKey) => cmd_export_key(),
        Some(Commands::Members) => cmd_members(),
        Some(Commands::Search { query, channel, limit }) => cmd_search(&query, channel.as_deref(), limit),
    }
}

// ── Commands ──────────────────────────────────────────────────────────────────

fn cmd_identity() -> Result<()> {
    let identity = config::ensure_identity()?;
    println!("{}", "Identity".bold());
    println!("  fingerprint:  {}", identity.fingerprint().cyan());
    println!("  public key:   {}", identity.public_key_hex().dimmed());
    let signing_hex = identity.signing_public_hex();
    if !signing_hex.is_empty() {
        println!("  signing key:  {}", signing_hex.dimmed());
    }
    println!("  config dir:   {}", config::config_dir().display());
    Ok(())
}

fn cmd_init(name: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let path = std::env::current_dir()?.join(name);

    if path.exists() {
        bail!("directory '{}' already exists", name);
    }

    let _repo = repo::Repo::init(&path, name, &identity)?;

    println!("{} initialized server '{}'", "+".green().bold(), name);
    println!("  channel: #general");
    println!();
    println!("Publish to GitHub:");
    println!("  cd {name}");
    println!("  gh repo create {name} --public --source=. --push");
    Ok(())
}

fn cmd_clone(url: &str, dir: Option<&str>) -> Result<()> {
    let identity = config::ensure_identity()?;

    let dir_name = dir.map(String::from).unwrap_or_else(|| {
        url.rsplit('/')
            .next()
            .unwrap_or("server")
            .trim_end_matches(".git")
            .to_string()
    });

    let output = std::process::Command::new("git")
        .args(["clone", url, &dir_name])
        .output()
        .context("git clone failed")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git clone failed: {}", stderr.trim());
    }

    let path = std::env::current_dir()?.join(&dir_name);
    let repo = repo::Repo::open(&path)?;

    let channels = repo.list_channels()?;
    let mut accessible = Vec::new();
    for ch in &channels {
        if repo.load_channel_key(ch, &identity).is_ok() {
            accessible.push(ch.clone());
        }
    }

    println!("{} cloned server into {}/", "+".green().bold(), dir_name);
    if accessible.is_empty() {
        // Auto-submit join request
        let _ = repo.submit_pending_join(&identity);
        println!(
            "  {} submitted join request — ask an admin to approve you",
            "!".yellow().bold()
        );
    } else {
        let names: Vec<_> = accessible.iter().map(|c| format!("#{}", c)).collect();
        println!("  channels: {}", names.join(", "));
    }

    Ok(())
}

fn cmd_channels() -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;
    let channels = repo.list_channels()?;
    let server_path = repo.path.to_string_lossy().to_string();

    if channels.is_empty() {
        println!("No channels.");
        return Ok(());
    }

    for ch in &channels {
        let access = repo.load_channel_key(ch, &identity).is_ok();
        if access {
            let files = repo.list_message_files(ch)?;
            let last_read_ts = config::last_read(&server_path, ch);

            // Count unread by checking filenames (timestamp is in the filename)
            let unread = files.iter().filter(|f| {
                f.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.split('-').next())
                    .and_then(|ts| ts.parse::<i64>().ok())
                    .map(|ts| ts > last_read_ts)
                    .unwrap_or(false)
            }).count();

            let unread_str = if unread > 0 {
                format!(" ({})", unread).yellow().to_string()
            } else {
                String::new()
            };
            println!("  {} #{}{}", "+".green(), ch, unread_str);
        } else {
            println!("  {} #{}", "x".red(), ch);
        }
    }

    Ok(())
}

fn cmd_channel_create(name: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    if repo.path.join("channels").join(name).exists() {
        bail!("channel #{} already exists", name);
    }

    repo.create_channel(name, &identity)?;
    repo.commit_and_push(&format!("[gt] channel:create {}", name))?;

    println!("{} created #{}", "+".green().bold(), name);
    Ok(())
}

fn cmd_channel_set_ttl(channel: &str, days: u32) -> Result<()> {
    let repo = repo::Repo::open_cwd()?;

    let mut meta = repo.load_channel_meta(channel)?;
    meta.default_ttl = if days == 0 { None } else { Some(days) };
    repo.save_channel_meta(channel, &meta)?;

    repo.commit_and_push(&format!("[gt] channel:set-ttl {} {}d", channel, days))?;

    if days == 0 {
        println!(
            "{} disabled default TTL for #{}",
            "+".green().bold(),
            channel
        );
    } else {
        println!(
            "{} set default TTL for #{} to {} day(s)",
            "+".green().bold(),
            channel,
            days
        );
    }
    Ok(())
}

fn cmd_cleanup() -> Result<()> {
    let repo = repo::Repo::open_cwd()?;
    let count = repo.cleanup_expired()?;
    if count > 0 {
        repo.commit_and_push(&format!("[gt] cleanup {} expired messages", count))?;
        println!(
            "{} cleaned up {} expired message(s)",
            "+".green().bold(),
            count
        );
    } else {
        println!("No expired messages.");
    }
    Ok(())
}

fn cmd_send(channel: &str, content: &str, ttl: Option<u32>) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    let _ = repo.pull();

    let channel_key = repo.load_channel_key(channel, &identity)?;
    repo.write_message(channel, content, &identity, &channel_key, ttl)?;
    repo.commit_and_push(&format!("[gt] msg:{} 1", channel))?;

    Ok(())
}

fn cmd_edit(channel: &str, msg_id: &str, content: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    let _ = repo.pull();

    let channel_key = repo.load_channel_key(channel, &identity)?;
    repo.edit_message(channel, msg_id, content, &identity, &channel_key)?;
    repo.commit_and_push(&format!("[gt] edit:{} 1", channel))?;

    println!("{} edited {}", "+".green().bold(), msg_id);
    Ok(())
}

fn cmd_delete(channel: &str, msg_id: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    let _ = repo.pull();

    let channel_key = repo.load_channel_key(channel, &identity)?;
    repo.delete_message(channel, msg_id, &identity, &channel_key)?;
    repo.commit_and_push(&format!("[gt] del:{} 1", channel))?;

    println!("{} deleted {}", "+".green().bold(), msg_id);
    Ok(())
}

fn cmd_read(channel: &str, limit: usize) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    let _ = repo.pull();

    let channel_key = repo.load_channel_key(channel, &identity)?;
    let messages = repo.read_messages(channel, &channel_key, limit)?;

    if messages.is_empty() {
        println!("No messages in #{}.", channel);
        return Ok(());
    }

    let server_name = repo.server_name().unwrap_or_default();
    println!(
        "{}",
        format!("-- {} / #{} --", server_name, channel).bold()
    );
    println!();
    for msg in &messages {
        print_message(msg);
    }

    // Mark channel as read up to the latest message
    if let Some(last) = messages.last() {
        config::mark_read(&repo.path.to_string_lossy(), channel, last.ts);
    }

    Ok(())
}

fn cmd_watch(channel: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;
    let channel_key = repo.load_channel_key(channel, &identity)?;

    // Show last 10 as context
    let messages = repo.read_messages(channel, &channel_key, 10)?;
    let server_name = repo.server_name().unwrap_or_default();
    println!(
        "{}",
        format!("-- {} / #{} --", server_name, channel).bold()
    );
    println!();
    for msg in &messages {
        print_message(msg);
    }

    // Track what we've seen
    let mut known: HashSet<PathBuf> = repo.list_message_files(channel)?.into_iter().collect();

    println!("{}", "-- watching (Ctrl+C to stop) --".dimmed());

    loop {
        std::thread::sleep(std::time::Duration::from_secs(3));
        let _ = repo.pull();

        let current = repo.list_message_files(channel)?;
        let mut new_msgs = Vec::new();

        for path in &current {
            if !known.contains(path) {
                known.insert(path.clone());
                if let Ok(msg) = repo.read_message(path, &channel_key) {
                    new_msgs.push(msg);
                }
            }
        }

        new_msgs.sort_by_key(|m| m.ts);
        for msg in &new_msgs {
            print_message(msg);
        }
    }
}

fn cmd_pin(channel: &str, verify: Option<&str>) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;
    let channel_key = repo.load_channel_key(channel, &identity)?;

    match verify {
        Some(pin) => {
            if crypto::verify_pin(&channel_key, pin) {
                println!("{} PIN is valid", "+".green().bold());
            } else {
                println!("{} invalid PIN", "x".red().bold());
                std::process::exit(1);
            }
        }
        None => {
            let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
            let pin = crypto::derive_pin(&channel_key, &today);
            println!("{}", "Invite PIN".bold());
            println!("  channel: #{}", channel);
            println!("  pin:     {}", pin.cyan());
            println!("  expires: midnight UTC");
            println!();
            println!("Share this PIN with people you want to invite.");
            println!("They run: gt join <repo-url> --pin {}", pin);
        }
    }
    Ok(())
}

fn cmd_invite(pubkey_input: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    if let Some(username) = pubkey_input.strip_prefix('@') {
        // GitHub username invite
        let fp = repo.invite_github_user(username, &identity)?;
        repo.commit_and_push(&format!("[gt] member:add {} (@{})", fp, username))?;
        println!(
            "{} invited @{} ({})",
            "+".green().bold(),
            username,
            fp.cyan()
        );
    } else {
        // Existing hex pubkey flow
        let pubkey_hex = if Path::new(pubkey_input).exists() {
            std::fs::read_to_string(pubkey_input)?.trim().to_string()
        } else {
            pubkey_input.to_string()
        };
        let pubkey = crypto::Identity::public_key_from_hex(&pubkey_hex)?;
        let fp = repo.add_member(&pubkey, &identity)?;
        repo.commit_and_push(&format!("[gt] member:add {}", fp))?;
        println!("{} invited member {}", "+".green().bold(), fp.cyan());
        println!("  Remember to add them as a GitHub collaborator too.");
    }
    Ok(())
}

fn cmd_kick(fingerprint: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    if fingerprint == identity.fingerprint() {
        bail!("can't kick yourself");
    }

    let _ = repo.pull();
    repo.remove_member(fingerprint, &identity)?;
    repo.commit_and_push(&format!("[gt] member:remove {} (keys rotated)", fingerprint))?;

    println!(
        "{} removed {} and rotated all channel keys",
        "+".green().bold(),
        fingerprint.cyan()
    );
    Ok(())
}

fn cmd_export_key() -> Result<()> {
    let identity = config::ensure_identity()?;
    let export_path = std::env::current_dir()?.join("gittogether-key-backup.txt");

    let secret_hex = std::fs::read_to_string(config::config_dir().join("identity.secret"))?;
    let signing_secret_hex = std::fs::read_to_string(config::config_dir().join("signing.secret"))
        .unwrap_or_default();
    let mut backup = format!(
        "# gittogether identity backup\n# fingerprint: {}\n# KEEP THIS FILE SECRET\nsecret: {}\npublic: {}\n",
        identity.fingerprint(),
        secret_hex.trim(),
        identity.public_key_hex(),
    );
    if !signing_secret_hex.trim().is_empty() {
        backup.push_str(&format!(
            "signing_secret: {}\nsigning_public: {}\n",
            signing_secret_hex.trim(),
            identity.signing_public_hex(),
        ));
    }

    std::fs::write(&export_path, &backup)?;
    println!("{} exported to {}", "+".green().bold(), export_path.display());
    println!("  Keep this file safe — it can decrypt all your messages.");
    Ok(())
}

fn cmd_members() -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;
    let members = repo.list_member_pubkeys()?;

    if members.is_empty() {
        println!("No members.");
        return Ok(());
    }

    let my_fp = identity.fingerprint();
    for (fp, _) in &members {
        let tag = if *fp == my_fp { " (you)" } else { "" };
        println!("  {} {}{}", ".".dimmed(), fp.cyan(), tag);
    }

    Ok(())
}

fn cmd_search(query: &str, channel: Option<&str>, limit: usize) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;
    let _ = repo.pull();

    let channels = match channel {
        Some(ch) => vec![ch.to_string()],
        None => repo.list_channels()?,
    };

    let query_lower = query.to_lowercase();
    let mut results = Vec::new();

    for ch in &channels {
        if let Ok(channel_key) = repo.load_channel_key(ch, &identity) {
            let messages = repo.read_messages(ch, &channel_key, 500)?;
            for msg in messages {
                if msg.content.to_lowercase().contains(&query_lower) {
                    results.push((ch.clone(), msg));
                }
            }
        }
    }

    // Sort by timestamp, most recent first
    results.sort_by(|a, b| b.1.ts.cmp(&a.1.ts));
    results.truncate(limit);

    if results.is_empty() {
        println!("No results for '{}'.", query);
        return Ok(());
    }

    println!("{} result(s) for '{}':", results.len(), query);
    println!();
    for (ch, msg) in &results {
        let time = chrono::DateTime::from_timestamp_millis(msg.ts)
            .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "????-??-?? ??:??".to_string());
        println!(
            " #{} {} {} {}",
            ch.cyan(),
            time.dimmed(),
            msg.author.cyan(),
            msg.content
        );
    }

    Ok(())
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn print_message(msg: &model::Message) {
    let time = chrono::DateTime::from_timestamp_millis(msg.ts)
        .map(|dt| dt.format("%H:%M").to_string())
        .unwrap_or_else(|| "??:??".to_string());

    println!(
        " {} {} {} {}",
        time.dimmed(),
        msg.author.cyan(),
        msg.content,
        format!("[{}]", msg.id).dimmed()
    );
}

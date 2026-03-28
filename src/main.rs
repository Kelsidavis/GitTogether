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

    /// List server members
    Members,
}

#[derive(Subcommand)]
enum ChannelAction {
    /// Create a new channel
    Create { name: String },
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
        },
        Some(Commands::Send { channel, message }) => cmd_send(&channel, &message),
        Some(Commands::Read { channel, limit }) => cmd_read(&channel, limit),
        Some(Commands::Watch { channel }) => cmd_watch(&channel),
        Some(Commands::Invite { pubkey }) => cmd_invite(&pubkey),
        Some(Commands::Members) => cmd_members(),
    }
}

// ── Commands ──────────────────────────────────────────────────────────────────

fn cmd_identity() -> Result<()> {
    let identity = config::ensure_identity()?;
    println!("{}", "Identity".bold());
    println!("  fingerprint: {}", identity.fingerprint().cyan());
    println!("  public key:  {}", identity.public_key_hex().dimmed());
    println!("  config dir:  {}", config::config_dir().display());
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

    if channels.is_empty() {
        println!("No channels.");
        return Ok(());
    }

    for ch in &channels {
        let icon = if repo.load_channel_key(ch, &identity).is_ok() {
            "+".green().to_string()
        } else {
            "x".red().to_string()
        };
        println!("  {} #{}", icon, ch);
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

fn cmd_send(channel: &str, content: &str) -> Result<()> {
    let identity = config::ensure_identity()?;
    let repo = repo::Repo::open_cwd()?;

    let _ = repo.pull();

    let channel_key = repo.load_channel_key(channel, &identity)?;
    repo.write_message(channel, content, &identity, &channel_key)?;
    repo.commit_and_push(&format!("[gt] msg:{} 1", channel))?;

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

// ── Helpers ───────────────────────────────────────────────────────────────────

fn print_message(msg: &model::Message) {
    let time = chrono::DateTime::from_timestamp_millis(msg.ts)
        .map(|dt| dt.format("%H:%M").to_string())
        .unwrap_or_else(|| "??:??".to_string());

    println!(
        " {} {} {}",
        time.dimmed(),
        msg.author.cyan(),
        msg.content
    );
}

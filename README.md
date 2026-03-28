# gittogether

Encrypted chat over git repositories. Every server is a repo. Every message is an encrypted file. GitHub is the backend — but it can't read your messages.

## How it works

- **Servers** are git repositories (public or private)
- **Channels** are directories in the repo
- **Messages** are encrypted files committed to git
- **Members** hold X25519 keypairs — only they can decrypt
- **No custom server needed** — GitHub (or any git host) provides storage, auth, and transport

Messages are encrypted with XChaCha20-Poly1305 using per-channel symmetric keys. Channel keys are distributed via X25519 ECDH + HKDF, sealed individually to each member. The repo is public but the content is opaque.

## Install

```
cargo install --path .
```

Or build from source:

```
git clone git@github.com:Kelsidavis/GitTogether.git
cd GitTogether
cargo build --release
# binary at target/release/gittogether
```

## Quick start

### GUI

```
gittogether
```

Opens a browser-based setup wizard. Create your identity, start or join a server, and chat — all from the UI. Alias `gt=gittogether` for convenience.

### CLI

```bash
# Create your identity
gt identity

# Create a server
gt init my-server
cd my-server

# Publish to GitHub
gh repo create my-server --public --source=. --push

# Send messages
gt send general "hello world"
gt read general

# Watch for new messages (polls every 3s)
gt watch general

# Create channels
gt channel create dev

# Invite someone (they give you their public key)
gt invite <their-hex-pubkey>

# List members
gt members
```

### Joining a server

```bash
gt clone https://github.com/someone/their-server.git
cd their-server
gt read general
```

If you don't have access yet, share your public key (`gt identity`) with an admin so they can run `gt invite <your-pubkey>`.

## Architecture

```
.gittogether/
  server.json                     # server metadata (plaintext)
  keys/
    members/<fingerprint>.pub     # member X25519 public keys
    channels/<channel>/
      <fingerprint>.key.enc       # per-member sealed channel key

channels/<channel>/
  meta.json                       # channel name, topic
  messages/<YYYY-MM-DD>/
    <timestamp>-<fingerprint>-<nonce>.msg.enc   # encrypted messages
```

### Crypto

| Layer | Algorithm |
|---|---|
| Message encryption | XChaCha20-Poly1305 (symmetric, per-channel key) |
| Key distribution | X25519 ECDH + HKDF-SHA256 + XChaCha20-Poly1305 |
| Key derivation | HKDF-SHA256 |
| Hashing | SHA-256 (fingerprints) |

Each message file: `[1B version][24B nonce][ciphertext + 16B tag]`

Each sealed key: `[32B ephemeral pubkey][24B nonce][ciphertext + 16B tag]`

### Conflict-free writes

Every message is a new file with a unique name (`<timestamp>-<fingerprint>-<nonce>`). No file is ever modified after creation. This means `git rebase` always succeeds automatically on concurrent pushes — merge conflicts are structurally impossible.

### Git host portability

The protocol uses git operations, not GitHub APIs. Works with GitHub, GitLab, Gitea, Codeberg, or any bare git server.

## Commands

| Command | Description |
|---|---|
| `gt` / `gt setup` | Launch browser GUI |
| `gt identity` | Show or create your keypair |
| `gt init <name>` | Create a new server |
| `gt clone <url>` | Join a server |
| `gt channels` | List channels |
| `gt channel create <name>` | Create a channel |
| `gt send <ch> "msg"` | Send a message |
| `gt read <ch> [-n N]` | Read messages |
| `gt watch <ch>` | Live tail |
| `gt invite <pubkey>` | Invite a member |
| `gt members` | List members |

## What GitHub sees

GitHub stores the repo and can see: file names (which contain timestamps and fingerprints), file sizes, push timing, and collaborator list. It **cannot** see message content, channel keys, or anything encrypted. The threat model accepts metadata leakage in exchange for zero infrastructure.

## License

MIT

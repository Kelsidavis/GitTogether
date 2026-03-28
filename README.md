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

**One-line install** (macOS / Linux):

```
curl -fsSL https://raw.githubusercontent.com/Kelsidavis/GitTogether/main/install.sh | sh
```

**Homebrew**:

```
brew install --formula Formula/gittogether.rb
```

**From source** (requires Rust):

```
cargo install --path .
```

**Web client** (no install):

Open [kelsidavis.github.io/GitTogether](https://kelsidavis.github.io/GitTogether) in your browser. Uses WebCrypto + GitHub API — zero server, zero install.

## Quick start

### Web (no install)

1. Go to the web client
2. Paste a GitHub personal access token ([create one here](https://github.com/settings/tokens?type=beta) with repo access)
3. Enter `owner/repo` for the server
4. Chat

### GUI

```
gittogether
```

Opens a browser-based setup wizard. Alias `gt=gittogether` for convenience.

### CLI

```bash
# Create a server
gt init my-server && cd my-server

# Publish to GitHub
gh repo create my-server --public --source=. --push

# Send messages
gt send general "hello world"
gt read general
gt watch general

# Create channels
gt channel create dev

# Invite by GitHub username (fetches their SSH key automatically)
gt invite @someuser

# Or invite by public key
gt invite <hex-pubkey>

# List members
gt members
```

### Joining a server

```bash
gt clone https://github.com/someone/their-server.git
cd their-server
gt read general
```

If you don't have access, `gt clone` auto-submits a join request. An admin approves you from the GUI.

## Push notifications

Get notified on your phone when new messages arrive using [ntfy.sh](https://ntfy.sh) (free):

1. Subscribe to a topic in the ntfy app
2. Add `NTFY_TOPIC` as a GitHub Actions secret in your server repo
3. The included Action sends notifications on new messages (channel name only — content stays encrypted)

See [docs/notifications.md](docs/notifications.md) for details.

## Architecture

```
.gittogether/
  server.json                     # server metadata (plaintext)
  keys/
    members/<fingerprint>.pub     # member X25519 public keys
    channels/<channel>/
      <fingerprint>.key.enc       # per-member sealed channel key
  pending/                        # self-service join requests
    <fingerprint>.pub
  members/
    <fingerprint>.github          # GitHub username mapping

channels/<channel>/
  meta.json                       # channel name, topic
  messages/<YYYY-MM-DD>/
    <timestamp>-<fingerprint>-<nonce>.msg.enc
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

Every message is a new file with a unique name (`<timestamp>-<fingerprint>-<nonce>`). No file is ever modified after creation. Git rebase always succeeds automatically — merge conflicts are structurally impossible.

### Invite flow

`gt invite @username` fetches their Ed25519 SSH key from GitHub, converts it to X25519 via the birational map, encrypts channel keys, and adds them as a collaborator — one command.

### Git host portability

The protocol uses git operations, not GitHub APIs. Works with GitHub, GitLab, Gitea, Codeberg, or any bare git server. The web client uses the GitHub API but the CLI works with any host.

## Commands

| Command | Description |
|---|---|
| `gt` / `gt setup` | Launch browser GUI |
| `gt identity` | Show or create your keypair |
| `gt init <name>` | Create a new server |
| `gt clone <url>` | Join a server (auto-submits join request) |
| `gt channels` | List channels |
| `gt channel create <name>` | Create a channel |
| `gt send <ch> "msg"` | Send a message |
| `gt read <ch> [-n N]` | Read messages |
| `gt watch <ch>` | Live tail |
| `gt invite @user` | Invite by GitHub username |
| `gt invite <pubkey>` | Invite by hex public key |
| `gt members` | List members |

## What GitHub sees

GitHub stores the repo and can see: file names (timestamps + fingerprints), file sizes, push timing, and collaborator list. It **cannot** see message content, channel keys, or anything encrypted. The threat model accepts metadata leakage in exchange for zero infrastructure.

## License

MIT

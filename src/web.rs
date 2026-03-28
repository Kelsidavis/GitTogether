use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tiny_http::{Header, Method, Response, Server};

use crate::{config, crypto, repo};

const APP_HTML: &str = include_str!("app.html");

// ── Response types ───────────────────────────────────────────────────────────

#[derive(Serialize)]
struct StatusResponse {
    identity: Option<IdInfo>,
    servers: Vec<SrvInfo>,
}

#[derive(Serialize)]
struct IdInfo {
    fingerprint: String,
    pubkey: String,
}

#[derive(Serialize)]
struct SrvInfo {
    name: String,
    path: String,
    channels: Vec<String>,
}

#[derive(Serialize)]
struct ChResponse {
    name: String,
    channels: Vec<String>,
}

#[derive(Serialize)]
struct MsgView {
    time: String,
    author: String,
    content: String,
}

#[derive(Serialize)]
struct MsgsResponse {
    messages: Vec<MsgView>,
}

// ── Request types ────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct InitReq {
    name: String,
}

#[derive(Deserialize)]
struct CloneReq {
    url: String,
}

#[derive(Deserialize)]
struct SendReq {
    path: String,
    channel: String,
    content: String,
    ttl: Option<u32>,
}

#[derive(Deserialize)]
struct PublishReq {
    path: String,
}

#[derive(Deserialize)]
struct InviteReq {
    path: String,
    pubkey: String,
}

#[derive(Deserialize)]
struct CreateChReq {
    path: String,
    name: String,
}

#[derive(Deserialize)]
struct GhInviteReq {
    path: String,
    username: String,
}

#[derive(Serialize)]
struct PendingMember {
    fingerprint: String,
}

#[derive(Serialize)]
struct PendingResp {
    pending: Vec<PendingMember>,
}

#[derive(Deserialize)]
struct ApproveReq {
    path: String,
    fingerprint: String,
}

#[derive(Deserialize)]
struct KickReq {
    path: String,
    fingerprint: String,
}

#[derive(Deserialize)]
struct EditReq {
    path: String,
    channel: String,
    msg_id: String,
    content: String,
}

#[derive(Deserialize)]
struct DeleteReq {
    path: String,
    channel: String,
    msg_id: String,
}

// ── New response types ──────────────────────────────────────────────────────

#[derive(Serialize)]
struct GitInfoResp {
    remote_url: Option<String>,
    gh_available: bool,
}

#[derive(Serialize)]
struct MemberView {
    fingerprint: String,
    github: Option<String>,
}

#[derive(Serialize)]
struct MembersResp {
    members: Vec<MemberView>,
}

#[derive(Serialize)]
struct PublishResp {
    url: String,
}

// ── Server ───────────────────────────────────────────────────────────────────

pub fn run(working_dir: PathBuf) -> Result<()> {
    let server = Server::http("127.0.0.1:0")
        .map_err(|e| anyhow::anyhow!("failed to start: {}", e))?;

    let addr = server.server_addr().to_ip().unwrap();
    let url = format!("http://127.0.0.1:{}", addr.port());

    eprintln!("gittogether running at {}", url);

    #[cfg(target_os = "macos")]
    { let _ = std::process::Command::new("open").arg(&url).spawn(); }
    #[cfg(target_os = "linux")]
    { let _ = std::process::Command::new("xdg-open").arg(&url).spawn(); }
    #[cfg(target_os = "windows")]
    { let _ = std::process::Command::new("cmd").args(["/C", "start", &url]).spawn(); }

    for mut req in server.incoming_requests() {
        let path = req.url().to_string();
        let method = req.method().clone();

        let resp = match route(&mut req, &method, &path, &working_dir) {
            Ok(r) => r,
            Err(e) => {
                let body = serde_json::json!({"error": e.to_string()}).to_string();
                Response::from_string(body)
                    .with_status_code(400)
                    .with_header(ctype_json())
            }
        };

        let _ = req.respond(resp);
    }

    Ok(())
}

type Resp = Response<std::io::Cursor<Vec<u8>>>;

fn route(req: &mut tiny_http::Request, method: &Method, url: &str, wd: &Path) -> Result<Resp> {
    let path = url.split('?').next().unwrap_or(url);

    match (method, path) {
        (Method::Get, "/") => Ok(Response::from_string(APP_HTML).with_header(ctype_html())),

        (Method::Get, "/api/status") => json(&h_status(wd)?),

        (Method::Post, "/api/identity") => json(&h_create_id()?),

        (Method::Post, "/api/server/init") => {
            let b: InitReq = body_json(req)?;
            json(&h_init(wd, &b.name)?)
        }
        (Method::Post, "/api/server/clone") => {
            let b: CloneReq = body_json(req)?;
            json(&h_clone(wd, &b.url)?)
        }
        (Method::Post, "/api/server/send") => {
            let b: SendReq = body_json(req)?;
            json(&h_send(&b)?)
        }

        (Method::Get, "/api/server/channels") => {
            let q = qs(url);
            let p = q.get("path").ok_or_else(|| anyhow::anyhow!("missing path"))?;
            json(&h_channels(Path::new(p))?)
        }
        (Method::Get, "/api/server/messages") => {
            let q = qs(url);
            let p = q.get("path").ok_or_else(|| anyhow::anyhow!("missing path"))?;
            let ch = q.get("channel").ok_or_else(|| anyhow::anyhow!("missing channel"))?;
            let n: usize = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(50);
            json(&h_messages(Path::new(p), ch, n)?)
        }

        (Method::Get, "/api/server/git-info") => {
            let q = qs(url);
            let p = q.get("path").ok_or_else(|| anyhow::anyhow!("missing path"))?;
            json(&h_git_info(Path::new(p))?)
        }
        (Method::Post, "/api/server/publish") => {
            let b: PublishReq = body_json(req)?;
            json(&h_publish(Path::new(&b.path))?)
        }
        (Method::Get, "/api/server/members") => {
            let q = qs(url);
            let p = q.get("path").ok_or_else(|| anyhow::anyhow!("missing path"))?;
            json(&h_members(Path::new(p))?)
        }
        (Method::Post, "/api/server/invite") => {
            let b: InviteReq = body_json(req)?;
            json(&h_invite(Path::new(&b.path), &b.pubkey)?)
        }
        (Method::Post, "/api/server/create-channel") => {
            let b: CreateChReq = body_json(req)?;
            json(&h_create_channel(Path::new(&b.path), &b.name)?)
        }
        (Method::Post, "/api/server/invite-github") => {
            let b: GhInviteReq = body_json(req)?;
            json(&h_invite_github(Path::new(&b.path), &b.username)?)
        }
        (Method::Get, "/api/server/pending") => {
            let q = qs(url);
            let p = q
                .get("path")
                .ok_or_else(|| anyhow::anyhow!("missing path"))?;
            json(&h_pending(Path::new(p))?)
        }
        (Method::Post, "/api/server/approve") => {
            let b: ApproveReq = body_json(req)?;
            json(&h_approve(Path::new(&b.path), &b.fingerprint)?)
        }
        (Method::Post, "/api/server/kick") => {
            let b: KickReq = body_json(req)?;
            json(&h_kick(Path::new(&b.path), &b.fingerprint)?)
        }

        (Method::Get, "/api/server/pin") => {
            let q = qs(url);
            let p = q.get("path").ok_or_else(|| anyhow::anyhow!("missing path"))?;
            let ch = q.get("channel").ok_or_else(|| anyhow::anyhow!("missing channel"))?;
            json(&h_pin(Path::new(p), ch)?)
        }

        (Method::Post, "/api/server/edit") => {
            let b: EditReq = body_json(req)?;
            json(&h_edit(Path::new(&b.path), &b.channel, &b.msg_id, &b.content)?)
        }
        (Method::Post, "/api/server/delete") => {
            let b: DeleteReq = body_json(req)?;
            json(&h_delete(Path::new(&b.path), &b.channel, &b.msg_id)?)
        }

        _ => Ok(Response::from_string("not found").with_status_code(404)),
    }
}

// ── Handlers ─────────────────────────────────────────────────────────────────

fn h_status(wd: &Path) -> Result<StatusResponse> {
    let identity = config::ensure_identity().ok().map(|id| IdInfo {
        fingerprint: id.fingerprint(),
        pubkey: id.public_key_hex(),
    });

    let mut servers = Vec::new();
    if let Ok(entries) = std::fs::read_dir(wd) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.join(".gittogether").exists() {
                if let Ok(r) = repo::Repo::open(&p) {
                    servers.push(SrvInfo {
                        name: r.server_name().unwrap_or_else(|_| "unknown".into()),
                        path: p.to_string_lossy().into(),
                        channels: r.list_channels().unwrap_or_default(),
                    });
                }
            }
        }
    }

    Ok(StatusResponse { identity, servers })
}

fn h_create_id() -> Result<IdInfo> {
    let id = config::ensure_identity()?;
    Ok(IdInfo {
        fingerprint: id.fingerprint(),
        pubkey: id.public_key_hex(),
    })
}

fn h_init(wd: &Path, name: &str) -> Result<SrvInfo> {
    let identity = config::ensure_identity()?;
    let path = wd.join(name);

    if path.exists() {
        anyhow::bail!("directory '{}' already exists", name);
    }

    let r = repo::Repo::init(&path, name, &identity)?;
    Ok(SrvInfo {
        name: name.into(),
        path: path.to_string_lossy().into(),
        channels: r.list_channels().unwrap_or_default(),
    })
}

fn h_clone(wd: &Path, url: &str) -> Result<SrvInfo> {
    let _identity = config::ensure_identity()?;
    let dir_name = url.rsplit('/').next().unwrap_or("server").trim_end_matches(".git");
    let path = wd.join(dir_name);

    let out = std::process::Command::new("git")
        .args(["clone", url, &path.to_string_lossy()])
        .output()?;

    if !out.status.success() {
        anyhow::bail!("clone failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }

    let r = repo::Repo::open(&path)?;
    Ok(SrvInfo {
        name: r.server_name().unwrap_or_else(|_| dir_name.into()),
        path: path.to_string_lossy().into(),
        channels: r.list_channels().unwrap_or_default(),
    })
}

fn h_channels(path: &Path) -> Result<ChResponse> {
    let r = repo::Repo::open(path)?;
    Ok(ChResponse {
        name: r.server_name()?,
        channels: r.list_channels()?,
    })
}

fn h_messages(path: &Path, channel: &str, limit: usize) -> Result<MsgsResponse> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;
    let _ = r.pull();
    let key = r.load_channel_key(channel, &identity)?;
    let msgs = r.read_messages(channel, &key, limit)?;

    Ok(MsgsResponse {
        messages: msgs
            .iter()
            .map(|m| MsgView {
                time: chrono::DateTime::from_timestamp_millis(m.ts)
                    .map(|dt| dt.format("%H:%M").to_string())
                    .unwrap_or_else(|| "??:??".into()),
                author: m.author.clone(),
                content: m.content.clone(),
            })
            .collect(),
    })
}

fn h_send(req: &SendReq) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(Path::new(&req.path))?;
    let _ = r.pull();
    let key = r.load_channel_key(&req.channel, &identity)?;
    r.write_message(&req.channel, &req.content, &identity, &key, req.ttl)?;
    r.commit_and_push(&format!("[gt] msg:{} 1", req.channel))?;
    Ok(serde_json::json!({"ok": true}))
}

fn h_git_info(path: &Path) -> Result<GitInfoResp> {
    let r = repo::Repo::open(path)?;
    let remote_url = r.git(&["remote", "get-url", "origin"]).ok();
    let gh_available = std::process::Command::new("gh")
        .arg("--version")
        .output()
        .is_ok();
    Ok(GitInfoResp {
        remote_url,
        gh_available,
    })
}

fn h_publish(path: &Path) -> Result<PublishResp> {
    let r = repo::Repo::open(path)?;
    let name = r.server_name()?;

    let out = std::process::Command::new("gh")
        .args(["repo", "create", &name, "--public", "--source=.", "--push"])
        .current_dir(path)
        .output()
        .map_err(|e| anyhow::anyhow!("failed to run gh: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("gh repo create failed: {}", stderr.trim());
    }

    // After publish, get the remote URL
    let url = r
        .git(&["remote", "get-url", "origin"])
        .unwrap_or_else(|_| String::from_utf8_lossy(&out.stdout).trim().to_string());

    Ok(PublishResp { url })
}

fn h_members(path: &Path) -> Result<MembersResp> {
    let r = repo::Repo::open(path)?;
    let members = r.list_member_pubkeys()?;
    let meta_dir = r.path.join(".gittogether/members");
    Ok(MembersResp {
        members: members
            .iter()
            .map(|(fp, _)| {
                let github = std::fs::read_to_string(
                    meta_dir.join(format!("{}.github", fp)),
                )
                .ok()
                .map(|s| s.trim().to_string());
                MemberView {
                    fingerprint: fp.clone(),
                    github,
                }
            })
            .collect(),
    })
}

fn h_invite(path: &Path, pubkey_hex: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;
    let pubkey = crypto::Identity::public_key_from_hex(pubkey_hex)?;
    let fp = r.add_member(&pubkey, &identity)?;
    r.commit_and_push(&format!("[gt] member:add {}", fp))?;
    Ok(serde_json::json!({"ok": true, "fingerprint": fp}))
}

fn h_create_channel(path: &Path, name: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;

    if r.path.join("channels").join(name).exists() {
        anyhow::bail!("channel #{} already exists", name);
    }

    r.create_channel(name, &identity)?;
    r.commit_and_push(&format!("[gt] channel:create {}", name))?;
    Ok(serde_json::json!({"ok": true}))
}

fn h_invite_github(path: &Path, username: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;
    let fp = r.invite_github_user(username, &identity)?;
    r.commit_and_push(&format!("[gt] member:add {} (@{})", fp, username))?;
    Ok(serde_json::json!({"ok": true, "fingerprint": fp, "username": username}))
}

fn h_pending(path: &Path) -> Result<PendingResp> {
    let r = repo::Repo::open(path)?;
    let pending = r.list_pending()?;
    Ok(PendingResp {
        pending: pending
            .iter()
            .map(|(fp, _)| PendingMember {
                fingerprint: fp.clone(),
            })
            .collect(),
    })
}

fn h_pin(path: &Path, channel: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;
    let key = r.load_channel_key(channel, &identity)?;
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let pin = crypto::derive_pin(&key, &today);
    Ok(serde_json::json!({"pin": pin, "channel": channel, "expires": "midnight UTC"}))
}

fn h_approve(path: &Path, fingerprint: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;
    r.approve_pending(fingerprint, &identity)?;
    Ok(serde_json::json!({"ok": true}))
}

fn h_kick(path: &Path, fingerprint: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    if fingerprint == identity.fingerprint() {
        anyhow::bail!("can't kick yourself");
    }
    let r = repo::Repo::open(path)?;
    r.remove_member(fingerprint, &identity)?;
    r.commit_and_push(&format!("[gt] member:remove {} (keys rotated)", fingerprint))?;
    Ok(serde_json::json!({"ok": true}))
}

fn h_edit(path: &Path, channel: &str, msg_id: &str, content: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;
    let _ = r.pull();
    let key = r.load_channel_key(channel, &identity)?;
    r.edit_message(channel, msg_id, content, &identity, &key)?;
    r.commit_and_push(&format!("[gt] edit:{} 1", channel))?;
    Ok(serde_json::json!({"ok": true}))
}

fn h_delete(path: &Path, channel: &str, msg_id: &str) -> Result<serde_json::Value> {
    let identity = config::ensure_identity()?;
    let r = repo::Repo::open(path)?;
    let _ = r.pull();
    let key = r.load_channel_key(channel, &identity)?;
    r.delete_message(channel, msg_id, &identity, &key)?;
    r.commit_and_push(&format!("[gt] del:{} 1", channel))?;
    Ok(serde_json::json!({"ok": true}))
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn ctype_html() -> Header {
    Header::from_bytes("Content-Type", "text/html;charset=utf-8").unwrap()
}

fn ctype_json() -> Header {
    Header::from_bytes("Content-Type", "application/json").unwrap()
}

fn json<T: Serialize>(data: &T) -> Result<Resp> {
    Ok(Response::from_string(serde_json::to_string(data)?).with_header(ctype_json()))
}

fn body_json<T: serde::de::DeserializeOwned>(req: &mut tiny_http::Request) -> Result<T> {
    let mut s = String::new();
    req.as_reader().read_to_string(&mut s)?;
    Ok(serde_json::from_str(&s)?)
}

fn qs(url: &str) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    if let Some(q) = url.split('?').nth(1) {
        for pair in q.split('&') {
            let mut kv = pair.splitn(2, '=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                m.insert(pctdec(k), pctdec(v));
            }
        }
    }
    m
}

fn pctdec(s: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let h = bytes.next().unwrap_or(0);
                let l = bytes.next().unwrap_or(0);
                if let Ok(v) = u8::from_str_radix(&format!("{}{}", h as char, l as char), 16) {
                    out.push(v);
                }
            }
            b'+' => out.push(b' '),
            _ => out.push(b),
        }
    }
    String::from_utf8_lossy(&out).into()
}

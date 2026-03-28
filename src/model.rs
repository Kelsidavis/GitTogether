use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub v: u8,
    pub id: String,
    pub author: String,
    pub ts: i64,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>, // days until expiration, None = never expires
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>, // hex-encoded Ed25519 signature
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditEvent {
    pub v: u8,
    pub target: String,  // message ID to edit
    pub author: String,
    pub ts: i64,
    pub new_content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteEvent {
    pub v: u8,
    pub target: String,  // message ID to delete
    pub author: String,
    pub ts: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ServerMeta {
    pub name: String,
    pub protocol_version: u8,
    pub created: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChannelMeta {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    pub created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_ttl: Option<u32>, // default TTL for messages in this channel
}

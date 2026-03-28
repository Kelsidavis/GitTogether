use anyhow::{anyhow, Result};
use base64::Engine;
use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::path::Path;
use x25519_dalek::{PublicKey, StaticSecret};

pub struct Identity {
    secret_bytes: [u8; 32],
    pub public: PublicKey,
}

impl Identity {
    pub fn generate() -> Self {
        let mut secret_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut secret_bytes);
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        Self {
            secret_bytes,
            public,
        }
    }

    pub fn secret(&self) -> StaticSecret {
        StaticSecret::from(self.secret_bytes)
    }

    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.public)
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public.as_bytes())
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("identity.secret"), hex::encode(self.secret_bytes))?;
        std::fs::write(
            dir.join("identity.pub"),
            hex::encode(self.public.as_bytes()),
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("identity.secret"),
                std::fs::Permissions::from_mode(0o600),
            )?;
        }
        Ok(())
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let hex_str = std::fs::read_to_string(dir.join("identity.secret"))
            .map_err(|_| anyhow!("no identity found — run `gittogether identity` first"))?;
        let secret_bytes: [u8; 32] = hex::decode(hex_str.trim())?
            .try_into()
            .map_err(|_| anyhow!("invalid secret key"))?;
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        Ok(Self {
            secret_bytes,
            public,
        })
    }

    pub fn public_key_from_hex(hex_str: &str) -> Result<PublicKey> {
        let bytes: [u8; 32] = hex::decode(hex_str.trim())?
            .try_into()
            .map_err(|_| anyhow!("invalid public key (expected 64 hex chars)"))?;
        Ok(PublicKey::from(bytes))
    }
}

pub fn fingerprint_of(pubkey: &PublicKey) -> String {
    use sha2::Digest;
    let hash = Sha256::digest(pubkey.as_bytes());
    hex::encode(&hash[..4])
}

pub fn generate_channel_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}

/// Hybrid encrypt: X25519 ECDH + HKDF-SHA256 + XChaCha20-Poly1305.
/// Output: [32B ephemeral pubkey][24B nonce][ciphertext + 16B tag]
pub fn seal_for_recipient(plaintext: &[u8], recipient: &PublicKey) -> Result<Vec<u8>> {
    // Ephemeral keypair for this sealed message
    let mut eph_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut eph_bytes);
    let eph_secret = StaticSecret::from(eph_bytes);
    let eph_public = PublicKey::from(&eph_secret);

    // ECDH
    let shared = eph_secret.diffie_hellman(recipient);

    // KDF
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut derived = [0u8; 32];
    hk.expand(b"gittogether-v1-seal", &mut derived)
        .map_err(|_| anyhow!("hkdf expand failed"))?;

    // Encrypt
    let cipher =
        XChaCha20Poly1305::new_from_slice(&derived).map_err(|_| anyhow!("bad derived key"))?;
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = chacha20poly1305::aead::generic_array::GenericArray::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| anyhow!("seal encrypt failed"))?;

    let mut out = Vec::with_capacity(32 + 24 + ciphertext.len());
    out.extend_from_slice(eph_public.as_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a sealed message using our static secret.
pub fn open_sealed(sealed: &[u8], secret: &StaticSecret) -> Result<Vec<u8>> {
    if sealed.len() < 32 + 24 + 16 {
        return Err(anyhow!("sealed data too short"));
    }

    let eph_pub_bytes: [u8; 32] = sealed[..32]
        .try_into()
        .map_err(|_| anyhow!("bad ephemeral pubkey"))?;
    let eph_public = PublicKey::from(eph_pub_bytes);
    let nonce_bytes = &sealed[32..56];
    let ciphertext = &sealed[56..];

    // ECDH
    let shared = secret.diffie_hellman(&eph_public);

    // KDF (same parameters as seal)
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut derived = [0u8; 32];
    hk.expand(b"gittogether-v1-seal", &mut derived)
        .map_err(|_| anyhow!("hkdf expand failed"))?;

    // Decrypt
    let cipher =
        XChaCha20Poly1305::new_from_slice(&derived).map_err(|_| anyhow!("bad derived key"))?;
    let nonce = chacha20poly1305::aead::generic_array::GenericArray::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| anyhow!("unseal failed — wrong key or corrupted data"))
}

/// Symmetric encrypt with channel key.
/// Output: [1B version=0x01][24B nonce][ciphertext + 16B tag]
pub fn encrypt_message(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad channel key"))?;
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = chacha20poly1305::aead::generic_array::GenericArray::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| anyhow!("message encrypt failed"))?;

    let mut out = Vec::with_capacity(1 + 24 + ct.len());
    out.push(0x01);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Symmetric decrypt with channel key.
pub fn decrypt_message(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    if data.len() < 1 + 24 + 16 {
        return Err(anyhow!("encrypted message too short"));
    }
    if data[0] != 0x01 {
        return Err(anyhow!("unsupported message version: {}", data[0]));
    }

    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad channel key"))?;
    let nonce = chacha20poly1305::aead::generic_array::GenericArray::from_slice(&data[1..25]);
    cipher
        .decrypt(nonce, &data[25..])
        .map_err(|_| anyhow!("message decrypt failed — wrong key or corrupted data"))
}

/// Derive a 6-digit PIN from a channel key and date string.
/// PIN rotates daily. Only holders of the channel key can compute it.
pub fn derive_pin(channel_key: &[u8; 32], date: &str) -> String {
    let hk = Hkdf::<Sha256>::new(Some(date.as_bytes()), channel_key);
    let mut pin_bytes = [0u8; 3];
    hk.expand(b"gittogether-pin-v1", &mut pin_bytes)
        .expect("hkdf expand failed");

    // Convert 3 bytes to a 6-digit number
    let num = (pin_bytes[0] as u32) << 16
            | (pin_bytes[1] as u32) << 8
            | (pin_bytes[2] as u32);
    let pin = num % 1_000_000;
    format!("{:06}", pin)
}

/// Verify a PIN against a channel key. Checks today and yesterday
/// (to handle timezone edge cases).
pub fn verify_pin(channel_key: &[u8; 32], pin: &str) -> bool {
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let yesterday = (chrono::Utc::now() - chrono::Duration::days(1))
        .format("%Y-%m-%d")
        .to_string();

    derive_pin(channel_key, &today) == pin || derive_pin(channel_key, &yesterday) == pin
}

pub fn random_nonce_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Convert an Ed25519 public key (32 bytes) to an X25519 public key.
/// Uses the birational map: u = (1 + y) / (1 - y) mod p
/// where y is the Edwards y-coordinate and u is the Montgomery u-coordinate.
pub fn ed25519_pubkey_to_x25519(ed25519_pub: &[u8; 32]) -> PublicKey {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use curve25519_dalek::montgomery::MontgomeryPoint;

    let compressed = CompressedEdwardsY::from_slice(ed25519_pub).unwrap();
    let edwards_point = compressed.decompress().expect("invalid Ed25519 public key");
    let montgomery: MontgomeryPoint = edwards_point.to_montgomery();
    PublicKey::from(montgomery.to_bytes())
}

/// Parse an SSH ed25519 public key line and return the raw 32-byte key.
/// Input format: "ssh-ed25519 AAAA...base64... optional-comment"
pub fn parse_ssh_ed25519(line: &str) -> Result<[u8; 32]> {
    let parts: Vec<&str> = line.trim().split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "ssh-ed25519" {
        return Err(anyhow!("not an ssh-ed25519 key"));
    }

    // Decode base64
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(parts[1])
        .map_err(|_| anyhow!("invalid base64 in SSH key"))?;

    // SSH key format: [4 bytes len]["ssh-ed25519"][4 bytes len][32 bytes key]
    if decoded.len() < 4 + 11 + 4 + 32 {
        return Err(anyhow!("SSH key too short"));
    }

    // Read the type string length
    let type_len = u32::from_be_bytes(decoded[0..4].try_into().unwrap()) as usize;
    let key_offset = 4 + type_len + 4;

    if decoded.len() < key_offset + 32 {
        return Err(anyhow!("SSH key data too short"));
    }

    let key: [u8; 32] = decoded[key_offset..key_offset + 32]
        .try_into()
        .map_err(|_| anyhow!("invalid key length"))?;

    Ok(key)
}

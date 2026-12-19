use crate::hwid::HardwareProfile;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroize;

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct UserProfile {
    pub uid: i64,
    pub username: String,
    pub role: String,
    pub expires_at: Option<String>,
    pub licensed: bool,
    #[serde(default)]
    pub locked: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: String,
    pub user: UserProfile,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct PublicKeyResponse {
    pub algorithm: String,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoaderManifest {
    pub version: String,
    pub min_version: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub issued_at: String,
    pub signature: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct LaunchTokenResponse {
    pub launch_token: String,
    pub expires_at: String,
    pub ttl_secs: i64,
    pub issued_at: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
struct HandshakeResponse {
    channel_id: String,
    server_ephemeral_pub_hex: String,
    server_nonce_hex: String,
    expires_at: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct EncryptedEnvelopeResponse {
    channel_id: String,
    seq: u64,
    nonce_hex: String,
    ciphertext_b64: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct ApiErrorEnvelope {
    error: ApiErrorDetail,
}

#[derive(Debug, Deserialize)]
struct ApiErrorDetail {
    message: String,
}

#[derive(Debug, Serialize)]
struct LoginBody<'a> {
    username: &'a str,
    password: &'a str,
    hwid: &'a str,
    client_version: &'a str,
    hardware: &'a HardwareProfile,
}

#[allow(dead_code)]
#[derive(Debug, Serialize)]
struct LoaderTokenLoginBody<'a> {
    loader_token: &'a str,
    hwid: &'a str,
    client_version: &'a str,
    hardware: &'a HardwareProfile,
}

struct SecureChannel {
    channel_id: String,
    shared_key: [u8; 32],
    tx_seq: u64,
    rx_seq: u64,
}

impl Drop for SecureChannel {
    fn drop(&mut self) {
        self.shared_key.zeroize();
    }
}

pub struct BackendApi {
    http: Client,
    base_url: String,
    verifying_key: Option<VerifyingKey>,
    verifying_key_hex: Option<String>,
    channel: Option<SecureChannel>,
}

impl BackendApi {
    pub fn new(base_url: &str, pinned_pubkey_hex: Option<&str>) -> Result<Self, String> {
        let http = Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?;

        let effective_pin: Option<&str> = pinned_pubkey_hex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| crate::security::compile_time_pinned_pubkey());

        let (verifying_key, verifying_key_hex) = match effective_pin {
            Some(hex_str) => (Some(parse_verifying_key(hex_str)?), Some(hex_str.to_ascii_lowercase())),
            None => (None, None),
        };

        Ok(Self {
            http,
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            verifying_key,
            verifying_key_hex,
            channel: None,
        })
    }

    pub fn verifying_key_hex(&self) -> Option<&str> {
        self.verifying_key_hex.as_deref()
    }

    pub fn ensure_verifying_key(&mut self) -> Result<(), String> {
        if self.verifying_key.is_some() {
            return Ok(());
        }
        let url = format!("{}{}", self.base_url, crate::obf_str!("/api/v1/security/public-key", 0x2B));
        let resp = self
            .http
            .get(&url)
            .send()
            .map_err(|e| format!("Cannot reach backend: {e}"))?;
        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }
        let pk: PublicKeyResponse = resp
            .json()
            .map_err(|e| format!("Invalid public key payload: {e}"))?;
        let vk = parse_verifying_key(&pk.public_key_hex)?;
        self.verifying_key = Some(vk);
        self.verifying_key_hex = Some(pk.public_key_hex.trim().to_ascii_lowercase());
        Ok(())
    }

    /// Establishes an X25519 + HKDF-SHA256 + ChaCha20-Poly1305 encrypted transport channel
    /// authenticated by the backend's Ed25519 signature.
    pub fn ensure_secure_channel(&mut self) -> Result<(), String> {
        if self.channel.is_some() {
            return Ok(());
        }
        self.ensure_verifying_key()?;
        let vk = self.verifying_key.as_ref().ok_or("Missing verifying key")?;
        let pk_hex = self
            .verifying_key_hex
            .as_deref()
            .ok_or("Missing verifying key hex")?;

        let client_secret = X25519StaticSecret::random_from_rng(rand::rngs::OsRng);
        let client_pub = X25519PublicKey::from(&client_secret);
        let client_pub_hex = hex::encode(client_pub.as_bytes());

        let mut client_nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut client_nonce);
        let client_nonce_hex = hex::encode(client_nonce);

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let url = format!("{}{}", self.base_url, crate::obf_str!("/api/v1/security/handshake", 0x3D));
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "client_ephemeral_pub_hex": client_pub_hex,
                "client_nonce_hex": client_nonce_hex,
                "timestamp": now_ts
            }))
            .send()
            .map_err(|e| format!("Secure handshake failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }

        let hs: HandshakeResponse = resp
            .json()
            .map_err(|e| format!("Invalid handshake payload: {e}"))?;

        let canonical = format!(
            "{}:{}:{}:{}:{}:{}:{}",
            crate::obf_str!("handshake:v2", 0x57),
            hs.channel_id,
            client_pub_hex,
            hs.server_ephemeral_pub_hex,
            client_nonce_hex,
            hs.server_nonce_hex,
            hs.expires_at
        );
        verify_signature(vk, canonical.as_bytes(), &hs.signature)
            .map_err(|_| "Handshake Ed25519 signature failed (possible MITM)".to_string())?;

        let server_pub_bytes = hex::decode(hs.server_ephemeral_pub_hex.trim())
            .map_err(|_| "Invalid server ephemeral key".to_string())?;
        let server_pub_arr: [u8; 32] = server_pub_bytes
            .try_into()
            .map_err(|_| "Invalid server ephemeral key length".to_string())?;
        let shared = client_secret.diffie_hellman(&X25519PublicKey::from(server_pub_arr));

        let salt = format!("{}:{pk_hex}", crate::obf_str!("astral-e2ee-v2", 0x61));
        let info = format!("{}:{}", client_nonce_hex, hs.server_nonce_hex);
        let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), shared.as_bytes());
        let mut shared_key = [0u8; 32];
        hk.expand(info.as_bytes(), &mut shared_key)
            .map_err(|_| "HKDF expansion failed".to_string())?;

        self.channel = Some(SecureChannel {
            channel_id: hs.channel_id,
            shared_key,
            tx_seq: 0,
            rx_seq: 0,
        });
        Ok(())
    }

    fn send_encrypted_envelope<T: for<'de> Deserialize<'de>>(
        &mut self,
        action: &str,
        bearer_token: Option<&str>,
        payload: Value,
    ) -> Result<T, String> {
        self.ensure_secure_channel()?;
        let vk = self.verifying_key.ok_or("Missing verifying key")?;
        let ch = self.channel.as_mut().ok_or("Missing secure channel")?;

        ch.tx_seq += 1;
        let seq = ch.tx_seq;
        let inner = json!({
            "action": action,
            "bearer_token": bearer_token,
            "payload": payload
        });
        let pt = serde_json::to_vec(&inner).map_err(|e| format!("Serialize error: {e}"))?;

        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce_hex = hex::encode(nonce_bytes);
        let aad = format!("{}:{}:c2s:{}", crate::obf_str!("astral-e2ee-v2", 0x4A), ch.channel_id, seq);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&ch.shared_key));
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &pt,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "Envelope encryption failed".to_string())?;

        let url = format!("{}{}", self.base_url, crate::obf_str!("/api/v1/security/envelope", 0x72));
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "channel_id": ch.channel_id,
                "seq": seq,
                "nonce_hex": nonce_hex,
                "ciphertext_b64": BASE64.encode(&ct)
            }))
            .send()
            .map_err(|e| format!("Encrypted request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }

        let env_resp: EncryptedEnvelopeResponse = resp
            .json()
            .map_err(|e| format!("Invalid encrypted response: {e}"))?;

        if env_resp.channel_id != ch.channel_id || env_resp.seq <= ch.rx_seq {
            return Err("Replayed or mismatched encrypted response".to_string());
        }
        ch.rx_seq = env_resp.seq;

        let canonical = format!(
            "env:v2:{}:{}:{}:{}",
            env_resp.channel_id, env_resp.seq, env_resp.nonce_hex, env_resp.ciphertext_b64
        );
        verify_signature(&vk, canonical.as_bytes(), &env_resp.signature)
            .map_err(|_| "Encrypted response signature verification failed".to_string())?;

        let rnonce = hex::decode(env_resp.nonce_hex.trim())
            .map_err(|_| "Invalid response nonce".to_string())?;
        if rnonce.len() != 12 {
            return Err("Invalid response nonce length".to_string());
        }
        let rct = BASE64
            .decode(env_resp.ciphertext_b64.trim())
            .map_err(|_| "Invalid response ciphertext".to_string())?;
        let raad = format!("{}:{}:s2c:{}", crate::obf_str!("astral-e2ee-v2", 0x1E), ch.channel_id, env_resp.seq);

        let rpt = cipher
            .decrypt(
                Nonce::from_slice(&rnonce),
                Payload {
                    msg: &rct,
                    aad: raad.as_bytes(),
                },
            )
            .map_err(|_| "Failed to decrypt or authenticate server response".to_string())?;

        serde_json::from_slice(&rpt).map_err(|e| format!("Invalid decrypted response JSON: {e}"))
    }

    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        hwid: &str,
        hardware: &HardwareProfile,
    ) -> Result<AuthResponse, String> {
        let body = LoginBody {
            username,
            password,
            hwid,
            client_version: "1.0.0",
            hardware,
        };
        let payload = serde_json::to_value(body).map_err(|e| format!("Serialize error: {e}"))?;
        self.send_encrypted_envelope("login", None, payload)
    }

    #[allow(dead_code)]
    pub fn login_with_loader_token(
        &mut self,
        loader_token: &str,
        hwid: &str,
        hardware: &HardwareProfile,
    ) -> Result<AuthResponse, String> {
        let body = LoaderTokenLoginBody {
            loader_token,
            hwid,
            client_version: "1.0.0",
            hardware,
        };
        let payload = serde_json::to_value(body).map_err(|e| format!("Serialize error: {e}"))?;
        self.send_encrypted_envelope("loader_token_login", None, payload)
    }

    pub fn fetch_manifest(&self, access_token: &str) -> Result<Option<LoaderManifest>, String> {
        let url = format!("{}{}", self.base_url, crate::obf_str!("/api/v1/loader/manifest", 0x69));
        let resp = self
            .http
            .get(&url)
            .bearer_auth(access_token)
            .send()
            .map_err(|e| format!("Manifest request failed: {e}"))?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }
        let manifest: LoaderManifest = resp
            .json()
            .map_err(|e| format!("Invalid manifest response: {e}"))?;

        if let Some(ref vk) = self.verifying_key {
            let canonical = format!(
                "manifest:{}:{}:{}:{}:{}:{}",
                manifest.version,
                manifest.min_version,
                manifest.filename,
                manifest.sha256,
                manifest.size_bytes,
                manifest.issued_at
            );
            verify_signature(vk, canonical.as_bytes(), &manifest.signature)
                .map_err(|_| "Manifest signature verification failed (possible MITM)".to_string())?;
        }
        Ok(Some(manifest))
    }

    pub fn download_jar(
        &mut self,
        access_token: &str,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, String> {
        self.ensure_secure_channel()?;
        let url = format!("{}{}", self.base_url, crate::obf_str!("/api/v1/loader/download", 0x52));
        let channel_id = self
            .channel
            .as_ref()
            .map(|c| c.channel_id.clone())
            .ok_or("Missing secure channel")?;

        let resp = self
            .http
            .get(&url)
            .bearer_auth(access_token)
            .header("x-astral-channel", &channel_id)
            .send()
            .map_err(|e| format!("Download failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }

        let enc_mode = resp
            .headers()
            .get("x-astral-encrypted")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let enc_nonce = resp
            .headers()
            .get("x-astral-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let enc_sig = resp
            .headers()
            .get("x-astral-signature")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let raw_bytes = resp
            .bytes()
            .map_err(|e| format!("Failed reading JAR bytes: {e}"))?
            .to_vec();

        if enc_mode.as_deref() != Some("chacha20-poly1305") {
            return Err("Refusing unencrypted client payload download (possible downgrade/MITM)".to_string());
        }
        let nonce_hex = enc_nonce.ok_or("Missing x-astral-nonce header")?;
        let sig_b64 = enc_sig.ok_or("Missing x-astral-signature header")?;
        let vk = self
            .verifying_key
            .as_ref()
            .ok_or("Missing Ed25519 verifying key for download verification")?;
        let sig_msg = format!("download:v2:{channel_id}:{expected_sha256}:{nonce_hex}");
        verify_signature(vk, sig_msg.as_bytes(), &sig_b64)
            .map_err(|_| "Encrypted JAR download signature verification failed".to_string())?;
        let nonce_raw = hex::decode(nonce_hex.trim())
            .map_err(|_| "Invalid download nonce hex".to_string())?;
        if nonce_raw.len() != 12 {
            return Err("Invalid download nonce length".to_string());
        }
        let ch = self.channel.as_ref().ok_or("Missing secure channel")?;
        let aad = format!("{}:{channel_id}:{expected_sha256}", crate::obf_str!("astral-jar-v2", 0x39));
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&ch.shared_key));
        let bytes = cipher
            .decrypt(
                Nonce::from_slice(&nonce_raw),
                Payload {
                    msg: &raw_bytes,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "Encrypted JAR decryption failed".to_string())?;

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err("Downloaded JAR integrity check (SHA-256) failed".to_string());
        }
        Ok(bytes)
    }

    pub fn issue_launch_token(
        &mut self,
        access_token: &str,
        uid: i64,
    ) -> Result<LaunchTokenResponse, String> {
        let token_resp: LaunchTokenResponse =
            self.send_encrypted_envelope("launch_token", Some(access_token), json!({}))?;

        if let Some(ref vk) = self.verifying_key {
            let mut hasher = Sha256::new();
            hasher.update(token_resp.launch_token.as_bytes());
            let token_hash = hex::encode(hasher.finalize());
            let canonical = format!(
                "launch:{}:{}:{}:{}",
                uid, token_resp.expires_at, token_hash, token_resp.issued_at
            );
            verify_signature(vk, canonical.as_bytes(), &token_resp.signature).map_err(|_| {
                "Launch token signature verification failed (possible MITM)".to_string()
            })?;
        }
        Ok(token_resp)
    }

    pub fn report_tamper(&self, access_token: Option<&str>, hwid: Option<&str>, env_flags: u64) {
        let url = format!("{}{}", self.base_url, crate::obf_str!("/api/v1/security/report", 0x2F));
        let mut req = self.http.post(&url).json(&json!({
            "incident_type": "loader_tamper_detected",
            "details": format!("Loader anti-debug guard triggered (flags=0x{env_flags:016x})"),
            "hwid": hwid,
            "env_flags": env_flags,
            "client_version": "1.0.0"
        }));
        if let Some(tok) = access_token {
            req = req.bearer_auth(tok);
        }
        let _ = req.send();
    }

    #[allow(dead_code)]
    pub fn logout(&self, access_token: &str) {
        let url = format!("{}/api/v1/auth/logout", self.base_url);
        let _ = self.http.post(&url).bearer_auth(access_token).send();
    }
}

fn parse_verifying_key(hex_str: &str) -> Result<VerifyingKey, String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|_| "Invalid public key hex".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|_| "Invalid Ed25519 public key".to_string())
}

fn verify_signature(vk: &VerifyingKey, message: &[u8], sig_b64: &str) -> Result<(), String> {
    let sig_bytes = BASE64
        .decode(sig_b64.trim())
        .map_err(|_| "Invalid signature encoding".to_string())?;
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Invalid signature length".to_string())?;
    let sig = Signature::from_bytes(&arr);
    vk.verify(message, &sig)
        .map_err(|_| "Signature mismatch".to_string())
}

fn extract_error(resp: reqwest::blocking::Response) -> String {
    let status = resp.status();
    if let Ok(text) = resp.text() {
        if let Ok(env) = serde_json::from_str::<ApiErrorEnvelope>(&text) {
            return env.error.message;
        }
        if !text.trim().is_empty() {
            return format!("HTTP {}: {}", status.as_u16(), text.trim());
        }
    }
    format!("Request failed (HTTP {})", status.as_u16())
}

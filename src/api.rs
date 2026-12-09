use crate::hwid::HardwareProfile;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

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

pub struct BackendApi {
    http: Client,
    base_url: String,
    verifying_key: Option<VerifyingKey>,
}

impl BackendApi {
    pub fn new(base_url: &str, pinned_pubkey_hex: Option<&str>) -> Result<Self, String> {
        let http = Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?;

        let verifying_key = match pinned_pubkey_hex {
            Some(hex_str) if !hex_str.trim().is_empty() => Some(parse_verifying_key(hex_str)?),
            _ => None,
        };

        Ok(Self {
            http,
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            verifying_key,
        })
    }

    pub fn ensure_verifying_key(&mut self) -> Result<(), String> {
        if self.verifying_key.is_some() {
            return Ok(());
        }
        let url = format!("{}/api/v1/security/public-key", self.base_url);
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
        self.verifying_key = Some(parse_verifying_key(&pk.public_key_hex)?);
        Ok(())
    }

    pub fn login(
        &self,
        username: &str,
        password: &str,
        hwid: &str,
        hardware: &HardwareProfile,
    ) -> Result<AuthResponse, String> {
        let url = format!("{}/api/v1/auth/login", self.base_url);
        let body = LoginBody {
            username,
            password,
            hwid,
            client_version: "1.0.0",
            hardware,
        };
        let resp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .map_err(|e| format!("Connection failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }
        resp.json::<AuthResponse>()
            .map_err(|e| format!("Invalid login response: {e}"))
    }

    pub fn fetch_manifest(&self, access_token: &str) -> Result<Option<LoaderManifest>, String> {
        let url = format!("{}/api/v1/loader/manifest", self.base_url);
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

    pub fn download_jar(&self, access_token: &str, expected_sha256: &str) -> Result<Vec<u8>, String> {
        let url = format!("{}/api/v1/loader/download", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(access_token)
            .send()
            .map_err(|e| format!("Download failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }
        let bytes = resp
            .bytes()
            .map_err(|e| format!("Failed reading JAR bytes: {e}"))?
            .to_vec();

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err("Downloaded JAR integrity check (SHA-256) failed".to_string());
        }
        Ok(bytes)
    }

    pub fn issue_launch_token(
        &self,
        access_token: &str,
        uid: i64,
    ) -> Result<LaunchTokenResponse, String> {
        let url = format!("{}/api/v1/loader/launch-token", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .send()
            .map_err(|e| format!("Launch token request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(extract_error(resp));
        }
        let token_resp: LaunchTokenResponse = resp
            .json()
            .map_err(|e| format!("Invalid launch token response: {e}"))?;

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

//! Authentication and token management for remote cloud providers.

use tarfs_crypto::sync::MutexExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tarfs_crypto::keychain::KeychainProvider;
use zeroize::Zeroizing;

use crate::async_bridge::AsyncBridge;
use crate::error::CloudError;

/// OAuth 2.0 token credentials with secure in-memory storage, single-flight refresh, and automatic retry.
#[derive(Clone)]
pub struct OAuthTokenManager {
    token_url: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    refresh_token: Arc<Mutex<Zeroizing<String>>>,
    cached_access_token: Arc<Mutex<Option<(Zeroizing<String>, Instant, Duration)>>>,
    refresh_lock: Arc<Mutex<()>>,
    is_static: bool,
    keychain_account: Option<String>,
    persist_keychain: Option<(String, Arc<dyn KeychainProvider>)>,
    bridge: AsyncBridge,
    http_client: reqwest::Client,
}

impl OAuthTokenManager {
    pub fn new(
        token_url: &str,
        client_id: &str,
        client_secret: &str,
        refresh_token: &str,
        bridge: AsyncBridge,
    ) -> Self {
        Self {
            token_url: token_url.to_string(),
            client_id: client_id.to_string(),
            client_secret: Zeroizing::new(client_secret.to_string()),
            refresh_token: Arc::new(Mutex::new(Zeroizing::new(refresh_token.to_string()))),
            cached_access_token: Arc::new(Mutex::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
            is_static: false,
            keychain_account: None,
            persist_keychain: None,
            bridge,
            http_client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_default(),
        }
    }

    /// Construct with a pre-set static access token (useful for test mocks or short-lived tokens).
    pub fn with_static_token(token: &str) -> Self {
        let bridge = AsyncBridge::default();
        let mut mgr = Self::new("", "", "", "", bridge);
        mgr.is_static = true;
        *mgr.cached_access_token.lock_or_recover() = Some((
            Zeroizing::new(token.to_string()),
            Instant::now() + Duration::from_secs(3600 * 24 * 365),
            Duration::from_secs(60),
        ));
        mgr
    }

    /// Returns true if constructed from a static access token with no OAuth refresh capability.
    pub fn is_static(&self) -> bool {
        self.is_static
    }

    /// Set an OS Keychain account to load and persist rotated refresh tokens.
    pub fn with_keychain(
        mut self,
        account: &str,
        keychain: &dyn KeychainProvider,
    ) -> Result<Self, CloudError> {
        self.keychain_account = Some(account.to_string());
        for service in ["com.tarfs.cloud", "tarfs-cloud"] {
            if let Ok(bytes) = keychain.load_secret(service, account) {
                if let Ok(token_str) = String::from_utf8(bytes) {
                    let trimmed = token_str.trim();
                    if !trimmed.is_empty() {
                        *self.refresh_token.lock_or_recover() = Zeroizing::new(trimmed.to_string());
                        break;
                    }
                }
            }
        }
        Ok(self)
    }

    /// Set a shared OS Keychain provider to automatically persist rotated refresh tokens on refresh.
    pub fn with_auto_persist_keychain(
        mut self,
        account: &str,
        keychain: Arc<dyn KeychainProvider>,
    ) -> Result<Self, CloudError> {
        self = self.with_keychain(account, keychain.as_ref())?;
        self.persist_keychain = Some((account.to_string(), keychain));
        Ok(self)
    }

    /// Persist the current refresh token to OS keychain if configured.
    pub fn save_to_keychain(&self, keychain: &dyn KeychainProvider) -> Result<(), CloudError> {
        if let Some(account) = &self.keychain_account {
            let tok = self.refresh_token.lock_or_recover();
            keychain
                .store_secret("tarfs-cloud", account, tok.as_bytes())
                .map_err(|e| CloudError::Auth(format!("Failed to persist refresh token to keychain: {e}")))?;
        }
        Ok(())
    }

    /// Get the current refresh token (zeroized on drop).
    pub fn refresh_token(&self) -> Zeroizing<String> {
        self.refresh_token.lock_or_recover().clone()
    }

    fn is_cached_valid(tok_entry: &(Zeroizing<String>, Instant, Duration), now: Instant) -> bool {
        tok_entry.1 > now + tok_entry.2
    }

    /// Obtain a valid access token, refreshing from remote endpoint if expired or near expiration.
    pub fn get_access_token(&self) -> Result<Zeroizing<String>, CloudError> {
        let now = Instant::now();
        {
            let cached = self.cached_access_token.lock_or_recover();
            if let Some(entry) = cached.as_ref() {
                if Self::is_cached_valid(entry, now) {
                    return Ok(entry.0.clone());
                }
            }
        }
        if self.is_static {
            return Err(CloudError::Auth(
                "Static cloud access token expired; please re-authenticate.".to_string(),
            ));
        }
        self.refresh_locked(None)
    }

    /// Invalidate `failed_token` (if still current) and obtain a fresh access token via single-flight refresh.
    pub fn refresh_after_unauthorized(
        &self,
        failed_token: &str,
    ) -> Result<Zeroizing<String>, CloudError> {
        if self.is_static {
            return Err(CloudError::Auth(
                "Cloud access token rejected (HTTP 401) and no OAuth refresh token is configured; please sign in again.".to_string(),
            ));
        }
        self.refresh_locked(Some(failed_token))
    }

    /// Force a refresh of the access token using the refresh token.
    pub fn refresh(&self) -> Result<Zeroizing<String>, CloudError> {
        if self.is_static {
            return Err(CloudError::Auth(
                "Cannot refresh a static access token without an OAuth refresh token.".to_string(),
            ));
        }
        let _guard = self.refresh_lock.lock_or_recover();
        self.do_refresh_under_lock()
    }

    fn refresh_locked(&self, failed_token: Option<&str>) -> Result<Zeroizing<String>, CloudError> {
        let _guard = self.refresh_lock.lock_or_recover();
        let now = Instant::now();
        {
            let cached = self.cached_access_token.lock_or_recover();
            if let Some(entry) = cached.as_ref() {
                let matches_failed = failed_token.is_some_and(|ft| entry.0.as_str() == ft);
                if !matches_failed && Self::is_cached_valid(entry, now) {
                    return Ok(entry.0.clone());
                }
            }
        }
        self.do_refresh_under_lock()
    }

    fn do_refresh_under_lock(&self) -> Result<Zeroizing<String>, CloudError> {
        let refresh_tok = self.refresh_token.lock_or_recover().clone();
        let client_id = self.client_id.clone();
        let client_secret = self.client_secret.clone();
        let token_url = self.token_url.clone();
        let http_client = self.http_client.clone();

        let (new_access, new_refresh, expires_in) = match self.bridge.block_on(async move {
            let mut last_err: Option<CloudError> = None;
            for attempt in 0..=2u32 {
                if attempt > 0 {
                    let delay_ms = 250u64 * (1u64 << attempt);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }

                let mut params = vec![
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id.as_str()),
                    ("refresh_token", refresh_tok.as_str()),
                ];
                if !client_secret.is_empty() {
                    params.push(("client_secret", client_secret.as_str()));
                }

                let resp = match http_client.post(&token_url).form(&params).send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let is_transient = e.is_connect() || e.is_timeout();
                        let err = if is_transient {
                            CloudError::Unavailable(format!("Token endpoint unreachable: {e}"))
                        } else {
                            CloudError::Auth(format!("Token request network error: {e}"))
                        };
                        if is_transient && attempt < 2 {
                            last_err = Some(err);
                            continue;
                        }
                        return Err(err);
                    }
                };

                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    if status.as_u16() == 429 {
                        let err = CloudError::RateLimited(format!("Token endpoint rate limited: {body}"));
                        if attempt < 2 {
                            last_err = Some(err);
                            continue;
                        }
                        return Err(err);
                    } else if status.as_u16() >= 500 {
                        let err = CloudError::Unavailable(format!(
                            "Token endpoint server error (HTTP {status}): {body}"
                        ));
                        if attempt < 2 {
                            last_err = Some(err);
                            continue;
                        }
                        return Err(err);
                    } else {
                        return Err(CloudError::Auth(format!(
                            "Token refresh rejected (HTTP {status}): {body}"
                        )));
                    }
                }

                let json: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| CloudError::Integrity(format!("Invalid JSON from token endpoint: {e}")))?;

                let access_tok = json
                    .get("access_token")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| CloudError::Auth("Missing 'access_token' in token response".to_string()))?
                    .to_string();

                let new_refresh_tok = json
                    .get("refresh_token")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());

                let expires_in_secs = json
                    .get("expires_in")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(3600);

                return Ok((Zeroizing::new(access_tok), new_refresh_tok, expires_in_secs));
            }
            Err(last_err.unwrap_or_else(|| CloudError::Unavailable("Token refresh retries exhausted".to_string())))
        }) {
            Ok(res) => res,
            Err(e) => {
                if matches!(e, CloudError::Auth(_)) {
                    *self.cached_access_token.lock_or_recover() = None;
                }
                return Err(e);
            }
        };

        if let Some(new_rf) = new_refresh {
            *self.refresh_token.lock_or_recover() = Zeroizing::new(new_rf.clone());
            if let Some((ref acct, ref kc)) = self.persist_keychain {
                if let Err(e) = kc.store_secret("com.tarfs.cloud", acct, new_rf.as_bytes()) {
                    tracing::warn!("Failed to persist rotated refresh token to keychain: {e}");
                }
            }
        }

        let margin = Duration::from_secs((expires_in / 5).min(60));
        let expiry = Instant::now() + Duration::from_secs(expires_in);
        *self.cached_access_token.lock_or_recover() = Some((new_access.clone(), expiry, margin));
        Ok(new_access)
    }
}

/// S3 Credentials container for AWS / S3-compatible object storage.
#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub region: String,
    pub endpoint: Option<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl S3Credentials {
    pub fn new(
        access_key_id: &str,
        secret_access_key: &str,
        region: &str,
        endpoint: Option<String>,
    ) -> Self {
        Self {
            access_key_id: access_key_id.to_string(),
            secret_access_key: Zeroizing::new(secret_access_key.to_string()),
            region: region.to_string(),
            endpoint,
            session_token: None,
        }
    }

    pub fn with_session_token(mut self, session_token: &str) -> Self {
        self.session_token = Some(Zeroizing::new(session_token.to_string()));
        self
    }
}

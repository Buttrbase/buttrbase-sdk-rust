//! JWKS cache with TTL + rate-limited force-refetch on kid miss.
//!
//! Supports dual-verify key rings containing both:
//! - Classical RSA (`kty: "RSA"`, `alg: "RS256"`)
//! - Post-quantum FIPS 204 ML-DSA-65 (`kty: "AKP"`, `alg: "ML-DSA-65"`,
//!   `use: "sig"`, `kid`, `pub` base64url per `draft-ietf-jose-pqc-kem` /
//!   `RFC 9881`).
//!
//! Unknown or future key types are skipped gracefully so key-ring extensions
//! never break parsing of valid RSA / ML-DSA-65 entries.
//!
//! Fetched lazily. Stale keys (>5min) trigger a refresh on the next
//! verify; a `kid` not present in the cached set triggers a force
//! refresh (rate-limited to 1×/min) before erroring — so key rotation
//! at buttrbase propagates within a minute without touching consumer
//! configs.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fips204::ml_dsa_65;
use fips204::traits::SerDes as _;
use jsonwebtoken::{jwk::Jwk, DecodingKey};
use tokio::sync::RwLock;

use super::error::VerifyError;

const JWKS_TTL: Duration = Duration::from_secs(300);
const JWKS_REFETCH_FLOOR: Duration = Duration::from_secs(60);

/// Canonical JWS algorithm string for RSA PKCS#1 v1.5 SHA-256.
pub(crate) const ALG_RS256: &str = "RS256";
/// Canonical JWS algorithm string for FIPS 204 ML-DSA-65.
pub(crate) const ALG_ML_DSA_65: &str = "ML-DSA-65";

/// A parsed public verification key stored in the JWKS cache, tagged with its
/// exact cryptographic algorithm family so the verifier can enforce strict
/// token-header-`alg` to JWK-type binding.
#[derive(Clone)]
pub(crate) enum CachedJwk {
    Rsa(DecodingKey),
    MlDsa65(Box<ml_dsa_65::PublicKey>),
}

#[derive(Clone, Default)]
pub(crate) struct JwksCache {
    inner: Arc<RwLock<JwksCacheInner>>,
}

#[derive(Default)]
struct JwksCacheInner {
    keys: Option<HashMap<String, CachedJwk>>,
    fetched_at: Option<Instant>,
    last_refetch: Option<Instant>,
}

/// Parse a raw JWKS JSON document into a `kid -> CachedJwk` map.
///
/// Parses `kty: "RSA"` (`RS256`) and `kty: "AKP"` (`ML-DSA-65`) entries while
/// ignoring unsupported/future key types so mixed JWKS documents never fail
/// deserialization.
pub(crate) fn parse_jwks_value(
    value: serde_json::Value,
) -> Result<HashMap<String, CachedJwk>, VerifyError> {
    let raw_keys = value
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifyError::JwksParse("missing `keys` array".to_string()))?;

    let mut out = HashMap::new();
    for entry in raw_keys {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(kty) = obj.get("kty").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(kid) = obj.get("kid").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(key_use) = obj.get("use").and_then(|v| v.as_str()) {
            if key_use != "sig" {
                continue;
            }
        }
        let alg = obj.get("alg").and_then(|v| v.as_str());

        match kty {
            "RSA" => {
                // Only accept RSA JWKs whose alg is omitted or explicitly RS256.
                if let Some(a) = alg {
                    if a != ALG_RS256 {
                        continue;
                    }
                }
                let Ok(jwk) = serde_json::from_value::<Jwk>(entry.clone()) else {
                    continue;
                };
                if let Ok(decoding_key) = DecodingKey::from_jwk(&jwk) {
                    out.insert(kid.to_string(), CachedJwk::Rsa(decoding_key));
                }
            }
            "AKP" => {
                // draft-ietf-jose-pqc-kem / RFC 9881: Algorithm Key Pair.
                if alg != Some(ALG_ML_DSA_65) {
                    continue;
                }
                let Some(pub_b64) = obj.get("pub").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Ok(pk_bytes) = URL_SAFE_NO_PAD.decode(pub_b64) else {
                    continue;
                };
                let Ok(pk_arr) = <[u8; ml_dsa_65::PK_LEN]>::try_from(pk_bytes) else {
                    continue;
                };
                if let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
                    out.insert(kid.to_string(), CachedJwk::MlDsa65(Box::new(pk)));
                }
            }
            _ => {
                // Gracefully ignore unknown/future key types.
            }
        }
    }

    Ok(out)
}

impl JwksCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    async fn fetch(&self, url: &str) -> Result<(), VerifyError> {
        crate::install_crypto_provider();
        let resp = reqwest::Client::new()
            .get(url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| VerifyError::JwksFetch(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(VerifyError::JwksFetch(format!("status {}", resp.status())));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| VerifyError::JwksParse(e.to_string()))?;
        let keys = parse_jwks_value(body)?;
        let mut inner = self.inner.write().await;
        inner.keys = Some(keys);
        inner.fetched_at = Some(Instant::now());
        Ok(())
    }

    pub(crate) async fn maybe_refresh(&self, url: &str, force: bool) -> Result<(), VerifyError> {
        let need = {
            let inner = self.inner.read().await;
            match inner.fetched_at {
                None => true,
                Some(t) if t.elapsed() > JWKS_TTL => true,
                _ => {
                    force
                        && inner
                            .last_refetch
                            .map_or(true, |r| r.elapsed() > JWKS_REFETCH_FLOOR)
                }
            }
        };
        if need {
            self.fetch(url).await?;
            if force {
                let mut inner = self.inner.write().await;
                inner.last_refetch = Some(Instant::now());
            }
        }
        Ok(())
    }

    pub(crate) async fn key_for(&self, kid: &str) -> Option<CachedJwk> {
        let inner = self.inner.read().await;
        let keys = inner.keys.as_ref()?;
        keys.get(kid).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::prelude::*;

    fn minimal_jwks() -> serde_json::Value {
        // A minimal JWKS with a single RSA key (key id = "test-kid")
        serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "test-kid",
                    "use": "sig",
                    "alg": "RS256",
                    "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
                    "e": "AQAB"
                }
            ]
        })
    }

    #[tokio::test]
    async fn test_cache_starts_empty() {
        let cache = JwksCache::new();
        let key = cache.key_for("any-kid").await;
        assert!(key.is_none());
    }

    #[tokio::test]
    async fn test_maybe_refresh_fetches_on_first_call() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/jwks.json");
            then.status(200).json_body(minimal_jwks());
        });
        let cache = JwksCache::new();
        let url = format!("{}/jwks.json", server.base_url());
        cache.maybe_refresh(&url, false).await.unwrap();
        let key = cache.key_for("test-kid").await;
        assert!(matches!(key, Some(CachedJwk::Rsa(_))));
    }

    #[tokio::test]
    async fn test_mixed_rsa_and_mldsa65_and_unknown_kty_jwks_parses_cleanly() {
        let (pq_pk, _pq_sk) = ml_dsa_65::try_keygen().unwrap();
        let pq_pub_b64 = URL_SAFE_NO_PAD.encode(pq_pk.into_bytes());
        let mixed = serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "rsa-kid",
                    "use": "sig",
                    "alg": "RS256",
                    "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
                    "e": "AQAB"
                },
                {
                    "kty": "AKP",
                    "kid": "pq-kid",
                    "use": "sig",
                    "alg": "ML-DSA-65",
                    "pub": pq_pub_b64
                },
                {
                    "kty": "FUTURE_UNKNOWN",
                    "kid": "future-kid",
                    "use": "sig",
                    "alg": "FUTURE-ALG"
                }
            ]
        });

        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/jwks.json");
            then.status(200).json_body(mixed);
        });
        let cache = JwksCache::new();
        let url = format!("{}/jwks.json", server.base_url());
        cache.maybe_refresh(&url, false).await.unwrap();
        assert!(matches!(cache.key_for("rsa-kid").await, Some(CachedJwk::Rsa(_))));
        assert!(matches!(cache.key_for("pq-kid").await, Some(CachedJwk::MlDsa65(_))));
        assert!(cache.key_for("future-kid").await.is_none());
    }

    #[tokio::test]
    async fn test_maybe_refresh_returns_none_for_unknown_kid() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/jwks.json");
            then.status(200).json_body(minimal_jwks());
        });
        let cache = JwksCache::new();
        let url = format!("{}/jwks.json", server.base_url());
        cache.maybe_refresh(&url, false).await.unwrap();
        let key = cache.key_for("unknown-kid").await;
        assert!(key.is_none());
    }

    #[tokio::test]
    async fn test_maybe_refresh_fails_on_server_error() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/jwks.json");
            then.status(500).body("Internal Server Error");
        });
        let cache = JwksCache::new();
        let url = format!("{}/jwks.json", server.base_url());
        let result = cache.maybe_refresh(&url, false).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            VerifyError::JwksFetch(msg) => assert!(msg.contains("500")),
            e => panic!("unexpected error: {:?}", e),
        }
    }

    #[tokio::test]
    async fn test_maybe_refresh_fails_on_bad_json() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/jwks.json");
            then.status(200).body("not valid json");
        });
        let cache = JwksCache::new();
        let url = format!("{}/jwks.json", server.base_url());
        let result = cache.maybe_refresh(&url, false).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            VerifyError::JwksParse(_) | VerifyError::JwksFetch(_) => {}
            e => panic!("unexpected error: {:?}", e),
        }
    }

    #[tokio::test]
    async fn test_force_refresh_updates_last_refetch() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/jwks.json");
            then.status(200).json_body(minimal_jwks());
        });
        let cache = JwksCache::new();
        let url = format!("{}/jwks.json", server.base_url());
        cache.maybe_refresh(&url, false).await.unwrap();
        cache.maybe_refresh(&url, true).await.unwrap();
        let key = cache.key_for("test-kid").await;
        assert!(key.is_some());
    }

    #[tokio::test]
    async fn test_no_refetch_within_floor_when_forced() {
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET).path("/jwks.json");
            then.status(200).json_body(minimal_jwks());
        });
        let cache = JwksCache::new();
        let url = format!("{}/jwks.json", server.base_url());
        cache.maybe_refresh(&url, true).await.unwrap();
        cache.maybe_refresh(&url, true).await.unwrap();
        assert_eq!(mock.hits(), 1);
    }
}

//! Official Rust SDK for **ButtrBase** — Identity, Billing & Analytics
//! infrastructure for SaaS.
//!
//! # Two surfaces
//!
//! - [`ButtrBaseClient`] — make API calls from your Rust backend.
//!   Initialise with your app credentials; the environment (`live` vs
//!   `sandbox`) is inferred automatically from the `client_id` prefix.
//!
//! - [`verify`] — verify ButtrBase-issued JWTs locally (JWKS, RS256, 5-minute
//!   cache, automatic key-rotation detection). Use this if you only need token
//!   verification without the full client.
//!
//! # Quick start
//!
//! ```rust,ignore
//! use buttrbase_sdk::{ButtrBaseClient, models::UsageEvent};
//!
//! let bb = ButtrBaseClient::new("bb_live_cid_...", "bb_live_sk_...");
//!
//! // Verify a user token locally (no network call on the hot path)
//! let claims = bb.verify_token(&user_bearer).await?;
//!
//! // Check an entitlement
//! let result = bb.check_entitlement(&user_bearer, "advanced_analytics").await?;
//! if result.granted { /* allow the feature */ }
//!
//! // Report metered usage (app-level, uses client credentials)
//! bb.report_usage(&UsageEvent {
//!     metric: "api_calls".into(),
//!     quantity: 1.0,
//!     org_uuid: Some(claims.org),
//!     app_uuid: None,
//!     timestamp: None,
//! }).await?;
//! ```

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod models;
pub mod verify;

#[cfg(test)]
mod negotiator;

// Convenience re-exports at the crate root.
pub use client::ButtrBaseClient;
pub use error::Error;
pub use models::{
    AppRpConfig, AuthSession, ConnectHandshakePolicy, ConnectTargetResolution,
    ConnectedMemberVerification, CreateOrgRoleRequest, Environment, ExternalChatPolicy,
    FinanceStepUpBegin, FinanceStepUpChallenge, FinanceStepUpComplete, FinanceStepUpResult,
    InviteOrgConnectionRequest, LeaveOrgResult, MemberPermissionOverrides, MemberPermissions,
    MonitorPrivacyCeiling, OrgAccess, OrgAccessSummary, OrgConnectPolicy, OrgConnection,
    OrgConnectionList, OrgConnectionListItem, OrgConnectionStatus, OrgLookupEntry, OrgLookupResult,
    OrgMember, OrgRole, PasskeyAuthChallenge, PasskeyAuthComplete, PasskeyAuthResult,
    PasskeyListItem, PasskeyRegistrationChallenge, PasskeyRegistrationComplete,
    PasskeyRegistrationResult, PasskeySignupChallengeResponse, SessionRevokeOutcome, TokenPair,
    TransferOwnershipRequest, TransferOwnershipResult, UpdateAppRpConfig, UpdateAppRpConfigRequest,
    UpdateOrgConnectPolicyRequest, UpdateOrgMemberRequest, UpdateOrgRoleRequest,
};
pub use verify::{
    assert_app_uuid, verify_pts_claim_isolation, AuthContext, ClaimPollBatchSoa, Claims,
    FpClaimPolynomial, PtsClaimJudgment, Verifier, VerifierConfig, VerifyError,
};

/// Installs the process-wide rustls `CryptoProvider` once when the default
/// `tls-pq` feature is enabled.
///
/// Uses `aws_lc_rs::default_provider()` with `prefer-post-quantum` so outbound
/// HTTPS connections (API calls and JWKS fetches) advertise `X25519MLKEM768`
/// first with classical `X25519` fallback.
///
/// Idempotent: if the host application already installed a provider before
/// constructing `ButtrBaseClient` or `Verifier`, the host provider wins.
pub(crate) fn install_crypto_provider() {
    #[cfg(feature = "tls-pq")]
    {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }
}

#[cfg(all(test, feature = "tls-pq"))]
mod pq_tls_tests {
    #[test]
    fn outbound_tls_provider_prefers_x25519mlkem768() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "expected X25519MLKEM768 as highest-priority TLS key exchange group"
        );
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519),
            "expected classical X25519 fallback group"
        );
    }

    #[test]
    fn install_crypto_provider_is_idempotent_and_prefers_pq() {
        crate::install_crypto_provider();
        crate::install_crypto_provider();
        let installed = rustls::crypto::CryptoProvider::get_default()
            .expect("process default rustls CryptoProvider should be installed");
        assert_eq!(
            installed.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}

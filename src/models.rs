use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ── App credentials ───────────────────────────────────────────────────────

/// Live/sandbox environment inferred from the credential prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Live,
    Sandbox,
}

impl Environment {
    pub(crate) fn from_client_id(client_id: &str) -> Self {
        if client_id.starts_with("bb_test_") {
            Self::Sandbox
        } else {
            Self::Live
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Sandbox => "sandbox",
        }
    }

    pub fn is_sandbox(&self) -> bool {
        matches!(self, Self::Sandbox)
    }
}

impl std::fmt::Display for Environment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── Auth / tokens ─────────────────────────────────────────────────────────

/// Access + refresh token pair returned after OTP verification.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenPair {
    /// The access token.
    ///
    /// `alias = "access_token"` because the backend spells it that way on
    /// `/api/auth/magic-link/verify` (`VerifyResponse { access_token, token_type,
    /// user, redirect_to }`). Without the alias this field is simply absent from
    /// the payload and, being required, fails deserialization — so
    /// `verify_magic_link` returned `Error::Unexpected` for every real response
    /// and magic-link sign-in could not be completed through this SDK at all.
    #[serde(alias = "access_token")]
    pub token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// The backend nests this under `user` on the magic-link response, so it
    /// stays `None` there; endpoints that return it flat still populate it.
    #[serde(default)]
    pub user_uuid: Option<Uuid>,
    /// The caller's role and effective permissions in the org the token was
    /// minted for, when the verify route returns them inline
    /// (`"org_access": { "role", "permissions" }`). Lets a client skip the
    /// separate post-login [`get_org_access`] round trip.
    ///
    /// `None` when the backend does not send it (older deployments, no-org
    /// sign-in). Treat it as a hint for the UI, not as authority: the server
    /// re-checks permissions on every request.
    ///
    /// [`get_org_access`]: crate::ButtrBaseClient::get_org_access
    #[serde(default, deserialize_with = "deserialize_lenient_org_access")]
    pub org_access: Option<OrgAccessSummary>,
}

/// `org_access` is an additive hint. A value in an unexpected shape becomes
/// `None` instead of failing the whole token pair, which would turn a
/// successful sign-in into an error.
fn deserialize_lenient_org_access<'de, D>(
    deserializer: D,
) -> Result<Option<OrgAccessSummary>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|v| serde_json::from_value(v).ok()))
}

/// Inline org access returned alongside a token pair by OTP verify.
///
/// The compact form of [`OrgAccess`]: role and permissions only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgAccessSummary {
    /// Org-scoped role (`owner`, `admin`, `member`, `viewer`, `guest`, or a
    /// custom workspace role name).
    #[serde(default)]
    pub role: Option<String>,
    /// Effective permission scopes, e.g. `humchat:files:download`.
    #[serde(default)]
    pub permissions: Vec<String>,
}

/// Returned when sending/refreshing — always just the new access token.
#[derive(Debug, Clone, Deserialize)]
pub struct AccessToken {
    pub token: String,
    pub refresh_token: Option<String>,
}

/// Result of requesting a magic-link sign-in email.
#[derive(Debug, Clone, Deserialize)]
pub struct MagicLinkSent {
    /// Whether the email was queued for delivery.
    pub sent: bool,
    /// In non-production (when the server enables dev echo), the raw one-time
    /// token is returned here so you can complete sign-in without email. Always
    /// `None` in production.
    #[serde(default)]
    pub dev_token: Option<String>,
    /// Seconds until the magic link expires.
    pub expires_in_seconds: i64,
}

// ── Entitlements ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct EntitlementResult {
    pub granted: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct EntitlementCheckResponse {
    pub data: EntitlementResult,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct EntitlementBatchResponseData {
    pub data: std::collections::HashMap<String, EntitlementResult>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EffectiveEntitlement {
    pub feature_key: String,
    pub granted: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

// ── Wallet ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct WalletSummary {
    pub balance_cents: i64,
    pub budget_limit_cents: Option<i64>,
    pub budget_period: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WalletTransaction {
    pub id: i32,
    pub kind: String,
    pub amount_cents: i64,
    pub description: Option<String>,
    pub created_at: String,
}

// ── Subscriptions ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct SubscriptionItem {
    pub id: i32,
    pub user_uuid: Option<Uuid>,
    pub price_id: Option<i32>,
    pub provider: String,
    pub provider_subscription_id: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

// ── Pricing ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct PricingPreviewRequest {
    pub price_id: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coupon_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seats: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PricingPreview {
    pub amount_cents: i64,
    pub currency: String,
    pub discount_cents: Option<i64>,
    pub tax_cents: Option<i64>,
    pub final_cents: i64,
    pub region_resolved: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckoutSessionRequest {
    pub price_id: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CheckoutSession {
    pub payment_url: String,
    pub session_id: Option<String>,
    pub provider: String,
}

// ── Usage reporting ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct UsageEvent {
    pub metric: String,
    pub quantity: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_uuid: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_uuid: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

// ── Analytics ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsEvent {
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

// ── Teams ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct TeamItem {
    pub id: i32,
    pub team_uuid: Uuid,
    pub org_uuid: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

// ── App management ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct AppEntry {
    pub app_uuid: Uuid,
    pub app_name: String,
    pub role: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppCredentialInfo {
    pub environment: String,
    pub client_id: String,
    pub client_secret_prefix: Option<String>,
    pub is_active: bool,
    pub created_at: Option<String>,
    pub rotated_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppCredentialsResponse {
    pub app_name: String,
    pub sandbox_enabled: bool,
    pub live: Option<AppCredentialInfo>,
    pub sandbox: Option<AppCredentialInfo>,
}

// ── Orgs ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct OrgEntry {
    pub org_uuid: Uuid,
    pub org_name: String,
    pub role: Option<String>,
}

// ── Billing ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct Invoice {
    pub id: i32,
    #[serde(default)]
    pub user_id: i32,
    pub subscription_id: Option<i32>,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub provider_invoice_id: String,
    pub amount: i32,
    #[serde(default)]
    pub status: String,
    pub invoice_pdf_url: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

// ── Error response shapes ─────────────────────────────────────────────────

/// `error` is either a string (`{"error":"connection not found"}`, the
/// backend `AppError` shape) or an object (`{"error":{"message","code"}}`).
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum ApiErrorValue {
    Detail(ApiErrorDetail),
    Message(String),
}

#[derive(Deserialize)]
pub(crate) struct ApiErrorBody {
    #[serde(default)]
    pub error: Option<ApiErrorValue>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ApiErrorDetail {
    pub message: String,
    pub code: Option<String>,
}

// ── Generic data wrapper ──────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct DataWrapper<T> {
    pub data: T,
}

/// Accepts either `{ "data": T }` or a bare `T`.
///
/// Used for routes whose backend handler is not on `main` yet, so the SDK
/// works whichever envelope the handler ships with. `Wrapped` is tried first:
/// a `T` whose fields are all defaulted would otherwise accept `{"data": …}`
/// as `Bare` and silently parse as empty.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum Enveloped<T> {
    Wrapped { data: T },
    Bare(T),
}

impl<T> Enveloped<T> {
    pub(crate) fn into_inner(self) -> T {
        match self {
            Self::Wrapped { data } | Self::Bare(data) => data,
        }
    }
}

// ── Auth ─────────────────────────────────────────────────────────────────────

#[derive(Serialize, Debug)]
pub struct RegisterRequest<'a> {
    pub email: &'a str,
    pub password: &'a str,
    pub org_name: &'a str,
    pub app_uuid: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<&'a str>,
}

// ── Auth: finalize-registration (0.3.0+) ─────────────────────────────────────
//
// Replaces the legacy `RegisterRequest`. Instead of unconditionally creating
// an org named after the email's domain, the caller provides an explicit
// `OrgChoice` — either creating a new org by name or accepting an
// invitation by token. See README "Compatibility & gotchas" for the
// migration recipe from 0.2.x.

/// Tagged enum: what to do about the org during finalize-registration.
#[derive(Serialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OrgChoice<'a> {
    /// Create a brand-new organization with this name. The new user becomes
    /// the admin. Server validates uniqueness — a 409 with body
    /// `{"error": "...taken..."}` means the name was just claimed.
    Create { name: &'a str },
    /// Consume an existing org's invitation. The user is added with the
    /// role on the invitation.
    AcceptInvite { invitation_token: &'a str },
}

#[derive(Serialize, Debug)]
pub struct FinalizeRegistrationRequest<'a> {
    pub email: &'a str,
    pub password: &'a str,
    pub app_uuid: Uuid,
    pub signup_token: &'a str,
    pub org_choice: OrgChoice<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<&'a str>,
}

/// Returned by `finalize_registration` and the deprecated `register`.
///
/// # Full signup contract
///
/// **Step 1 — send OTP**
/// ```text
/// POST /api/v1/auth/otp/send   (app Basic auth)
/// { "email": "alice@example.com", "app_uuid": "018f…" }
/// → 204 No Content
/// ```
///
/// **Step 2 — verify OTP → get signup_token**
/// ```text
/// POST /api/v1/auth/otp/verify   (app Basic auth)
/// { "email": "alice@example.com", "otp": "123456", "app_uuid": "018f…" }
/// → TokenPair { token: "<signup_token>", refresh_token?, user_uuid? }
/// ```
///
/// **Step 3 — finalize registration**
/// ```text
/// POST /api/v1/auth/finalize-registration   (app Basic auth)
/// {
///   "email":        "alice@example.com",
///   "password":     "s3cur3!",
///   "app_uuid":     "018f…",
///   "signup_token": "<token from step 2>",
///   "org_choice": { "type": "create", "name": "Acme Inc" }
///   // OR:        { "type": "accept_invite", "invitation_token": "Bd9…" }
///   "first_name":   "Alice",   // optional
///   "last_name":    "Smith"    // optional
/// }
/// → RegistrationResult (see below)
/// ```
///
/// **Org name availability check (before step 3)**
/// ```text
/// POST /api/v1/auth/check-org-name   (app Basic auth)
/// { "name": "Acme Inc" }
/// → CheckOrgNameResponse { available, reason?, normalized }
/// ```
#[derive(Deserialize, Debug, Clone)]
pub struct RegistrationResult {
    /// Short-lived JWT — use as `Authorization: Bearer <access_token>`.
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: Option<i64>,
    pub user_uuid: String,
    /// UUID of the org that was created or joined.
    pub org_uuid: String,
    /// Role the new user holds in that org (`"admin"` for new orgs,
    /// whatever is on the invitation for `AcceptInvite`).
    pub role: String,
    pub message: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct CheckOrgNameResponse {
    pub available: bool,
    pub reason: Option<String>,
    pub normalized: String,
}

// ── Org Invitations ──────────────────────────────────────────────────────────

#[derive(Serialize, Debug, Default)]
pub struct CreateInvitationRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<&'a str>,
    /// Lifetime of the invitation. Server-clamped to [1, 720].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_hours: Option<i64>,
}

#[derive(Deserialize, Debug)]
pub struct CreateInvitationResponse {
    pub id: i32,
    pub org_uuid: Uuid,
    pub email: Option<String>,
    pub role: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// PLAINTEXT token — server only stores `SHA-256(token)`. Capture or
    /// share via `signup_url` immediately; it can't be re-fetched.
    pub token: String,
    pub signup_url: String,
}

#[derive(Deserialize, Debug)]
pub struct InvitationPreview {
    pub org_uuid: Uuid,
    pub org_name: String,
    pub email: Option<String>,
    pub role: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub valid: bool,
    /// One of `expired | accepted | revoked | not_found`.
    pub invalid_reason: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct AcceptInvitationResponse {
    pub org_uuid: Uuid,
    pub org_name: String,
    pub role: String,
}

#[derive(Deserialize, Debug)]
pub struct InvitationListItem {
    pub id: i32,
    pub email: Option<String>,
    pub role: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub accepted_at: Option<chrono::DateTime<chrono::Utc>>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

// ── MFA / TOTP ───────────────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct MfaStatusResponse {
    pub enabled: bool,
    pub method: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct MfaEnrollResponse {
    pub secret: String,
    pub qr_code_url: String,
}

#[derive(Deserialize, Debug)]
pub struct RecoveryCodesResponse {
    pub codes: Vec<String>,
}

// ── Organization Security ────────────────────────────────────────────────────

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct SsoConnection {
    pub id: Option<i32>,
    pub connection_uuid: String,
    pub org_uuid: String,
    pub provider: String,
    pub name: String,
    pub config: Option<serde_json::Value>,
}

#[derive(Serialize, Debug)]
pub struct CreateSsoConnectionRequest<'a> {
    pub provider: &'a str,
    pub name: &'a str,
    pub config: serde_json::Value,
}

#[derive(Deserialize, Debug)]
pub struct AuditEvent {
    pub id: i64,
    pub org_uuid: String,
    pub actor: Option<String>,
    pub action: String,
    pub resource: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub timestamp: String,
}

// ── Sessions / Devices ───────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct SessionInfo {
    pub session_id: String,
    pub user_uuid: String,
    pub device_uuid: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: String,
}

#[derive(Serialize, Debug)]
pub struct CreateDeviceAccountRequest<'a> {
    pub email: &'a str,
    pub org_name: &'a str,
    pub org_uuid: &'a str,
}

// ── Entitlements ─────────────────────────────────────────────────────────────

#[derive(Serialize, Debug)]
pub struct EntitlementCheckRequest<'a> {
    pub feature: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_uuid: Option<&'a str>,
}

// ── Coupons / Gift Cards ─────────────────────────────────────────────────────

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Coupon {
    pub id: Option<i32>,
    pub code: String,
    pub product_id: Option<i32>,
    pub discount_type: String,
    pub discount_value: f64,
    pub active: Option<bool>,
    pub labels: Option<Vec<String>>,
}

#[derive(Deserialize, Debug)]
pub struct GiftCardValidation {
    pub valid: bool,
    pub balance: Option<f64>,
    pub currency: Option<String>,
}

// ── Admin: Signing Keys ─────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct SigningKey {
    pub key_id: String,
    pub algorithm: String,
    pub created_at: String,
    pub status: String,
}

#[derive(Deserialize, Debug)]
pub struct SigningAuditEntry {
    pub id: i64,
    pub key_id: String,
    pub action: String,
    pub timestamp: String,
}

// ── Admin: mTLS CA ───────────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct CertificateAuthority {
    pub org_uuid: String,
    pub ca_pem: String,
    pub created_at: String,
}

#[derive(Deserialize, Debug)]
pub struct Certificate {
    pub serial: String,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
    pub status: String,
}

// ── Admin: Secrets Vault ─────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct SecretEntry {
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Deserialize, Debug)]
pub struct SecretValue {
    pub name: String,
    pub value: String,
}

// ── Admin: Domains ───────────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct Domain {
    pub id: i32,
    pub domain: String,
    pub verified: bool,
    pub verification_token: Option<String>,
}

// ── Admin: Webhooks ──────────────────────────────────────────────────────────

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct WebhookEndpoint {
    pub id: Option<i32>,
    pub url: String,
    pub events: Vec<String>,
    pub created_at: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct WebhookDelivery {
    pub id: i64,
    pub endpoint_id: i32,
    pub event: String,
    pub status: String,
    pub attempted_at: String,
}

// ── Admin: JIT Elevation ─────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct JitGrant {
    pub grant_uuid: String,
    pub org_uuid: String,
    pub requester: String,
    pub status: String,
    pub created_at: String,
}

// ── Admin: Auth Events (Zero Trust) ──────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct AuthEvent {
    pub id: i64,
    pub org_uuid: String,
    pub user_uuid: Option<String>,
    pub event_type: String,
    pub ip: Option<String>,
    pub timestamp: String,
}

// ── Admin: Portal ────────────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct AdminPortalToken {
    pub token: String,
    pub expires_at: String,
}

// ── Payments ─────────────────────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct PaymentCheckoutSession {
    pub provider: String,
    pub provider_public_key: String,
    pub client_secret: String,
    pub session_id: String,
}

#[derive(Serialize, Debug)]
pub struct CreatePaymentCheckoutRequest<'a> {
    pub amount: u32,
    pub currency: &'a str,
    pub country: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_uuid: Option<&'a str>,
}

#[derive(Serialize, Debug)]
pub struct SendInvoiceRequest<'a> {
    pub amount: u32,
    pub currency: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_phone: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_email: Option<&'a str>,
    pub app_uuid: &'a str,
}

#[derive(Deserialize, Debug)]
pub struct SendInvoiceResponse {
    pub invoice_uuid: String,
    pub payment_url: String,
}

// ── SMS ──────────────────────────────────────────────────────────────────────

#[derive(Serialize, Debug)]
pub struct SendSmsRequest<'a> {
    pub phone: &'a str,
    pub message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_uuid: Option<&'a str>,
}

// ── Email ────────────────────────────────────────────────────────────────────

#[derive(Serialize, Debug)]
pub struct VerifyEmailIdentityRequest<'a> {
    pub email: &'a str,
    pub aws_access_key_id: &'a str,
    pub aws_secret_access_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aws_region: Option<&'a str>,
}

// ── Org Features ─────────────────────────────────────────────────────────────

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct OrgFeature {
    pub feature_id: String,
    pub enabled: bool,
}

// ── Invite-based registration ─────────────────────────────────────────────────

#[derive(Serialize, Debug, Clone)]
pub struct InviteAcceptRequest<'a> {
    pub token: &'a str,
    pub first_name: &'a str,
    pub last_name: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<&'a str>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct InviteAcceptResponse {
    pub user_uuid: String,
    pub org_uuid: String,
    pub role: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub message: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct OrgCheckResponse {
    pub name: String,
    pub available: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct SuperuserResponse {
    pub email: String,
    pub is_superuser: bool,
}

// ── Contact forms ─────────────────────────────────────────────────────────────

#[derive(Serialize, Debug, Clone)]
pub struct ContactRequest<'a> {
    pub name: &'a str,
    pub email: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company: Option<&'a str>,
    pub message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<&'a str>,
}

#[derive(Serialize, Debug, Clone)]
pub struct ContactUsRequest<'a> {
    pub name: &'a str,
    pub email: &'a str,
    pub subject: &'a str,
    pub message: &'a str,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ContactSubmitResponse {
    pub message: String,
    pub reference_id: String,
}

// ── Geo / IP ──────────────────────────────────────────────────────────────────

#[derive(Deserialize, Debug, Clone)]
pub struct GeoResponse {
    pub ip: String,
    pub country: String,
    pub timezone: String,
}

// ── OAuth start URL helper ──────────────────────────────────────────────────

/// OAuth provider supported by `/api/v1/auth/oauth/{provider}/start`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OAuthProvider {
    Google,
    Microsoft,
    Github,
    Apple,
}

impl OAuthProvider {
    /// The URL-path segment for this provider.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Microsoft => "microsoft",
            Self::Github => "github",
            Self::Apple => "apple",
        }
    }
}

// ── App-level OAuth provider configs (admin) ────────────────────────────────

#[derive(Deserialize, Debug, Clone)]
pub struct OAuthConfigSummary {
    pub provider: String,
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Serialize, Debug, Clone)]
pub struct CreateOAuthConfigRequest {
    pub provider: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub enabled: bool,
    /// Provider-specific extras as raw JSON. Required for Apple sign-in
    /// (shape: `{"team_id": "...", "key_id": "...", "private_key": "<PEM>"}`);
    /// the `private_key` field is stripped from the JSON server-side and
    /// re-stored as `private_key_encrypted` under the app's DEK. Optional /
    /// `None` for providers that don't need extras (Google, Microsoft,
    /// GitHub).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_extras: Option<serde_json::Value>,
}

/// Patch body. Each `Option::Some` field overwrites the stored value; `None`
/// leaves it as-is. To rotate the secret, set `client_secret` to the new
/// plaintext value.
#[derive(Serialize, Debug, Clone, Default)]
pub struct UpdateOAuthConfigRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Replace the provider_extras JSON entirely. For Apple, sending a
    /// fresh `private_key` triggers re-encryption under the app's DEK and
    /// rotates the stored ciphertext. Omit (or `None`) to leave the
    /// existing extras alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_extras: Option<serde_json::Value>,
}

// ── Audit log (admin) ───────────────────────────────────────────────────────

#[derive(Deserialize, Debug, Clone)]
pub struct AuditRow {
    pub id: i64,
    pub app_uuid: Uuid,
    pub actor_user_uuid: Option<Uuid>,
    pub action: String,
    pub target_id: Option<String>,
    pub details: Option<serde_json::Value>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Query parameters for `GET /api/v1/apps/{app_uuid}/audit-log`.
#[derive(Debug, Clone, Default)]
pub struct AuditLogQuery {
    /// Page size. Backend default is 200, capped at 1000.
    pub limit: Option<u64>,
    /// Returns only events whose `action` starts with this string. Examples:
    /// `"oauth_config."`, `"credentials."`, `"oauth_config.updated"`.
    pub action_prefix: Option<String>,
}

// ── Passkeys (WebAuthn), RP Config & Finance Step-Up ────────────────────────
//
// Most passkey ceremony endpoints wrap their payload in `{data: ...}` (the
// backend's `DataEnvelope<T>`). The SDK methods unwrap this for ergonomics.
// Management endpoints (`GET/PATCH /api/v1/me/passkeys`, `GET/PATCH
// /api/v1/apps/{app_uuid}/rp-config`) and `POST /api/passkeys/authenticate/complete`
// return their JSON payload directly at the top level.
//
// The WebAuthn challenge / credential blobs are pass-through `serde_json::Value`
// — we deliberately don't pull in `webauthn-rs` as a dep; consumers either
// hand the JSON to a browser via WASM or to a native authenticator helper.

fn default_bearer_token_type() -> String {
    "Bearer".to_string()
}

/// Deserialize an optional timestamp represented as either Unix-epoch seconds
/// (`i64`) or an RFC 3339 timestamp string (converted to Unix-epoch seconds).
fn deserialize_optional_unix_ts<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum TsValue {
        Int(i64),
        Str(String),
    }

    match Option::<TsValue>::deserialize(deserializer)? {
        None => Ok(None),
        Some(TsValue::Int(ts)) => Ok(Some(ts)),
        Some(TsValue::Str(s)) => {
            if let Ok(ts) = s.parse::<i64>() {
                return Ok(Some(ts));
            }
            DateTime::parse_from_rfc3339(&s)
                .map(|dt| Some(dt.timestamp()))
                .map_err(serde::de::Error::custom)
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct PasskeyRegistrationChallenge {
    /// WebAuthn `CreationChallengeResponse`. Pass `challenge.publicKey` to
    /// `navigator.credentials.create({publicKey: ...})` in the browser.
    pub challenge: serde_json::Value,
    /// Opaque server-signed blob; pass back unchanged to
    /// [`super::client::ButtrBaseClient::passkey_register_complete`].
    pub registration_state: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PasskeyRegistrationComplete {
    pub registration_state: String,
    /// WebAuthn `RegisterPublicKeyCredential` produced by the browser.
    pub credential: serde_json::Value,
    /// Optional application UUID to bind the credential to. When omitted, the
    /// `app_uuid` sealed inside `registration_state` is authoritative.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_uuid: Option<Uuid>,
    /// Optional human-readable label for the passkey (e.g. `"MacBook Pro"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
}

impl PasskeyRegistrationComplete {
    /// Construct a minimal registration completion payload with no optional
    /// `app_uuid` or `nickname` overrides.
    pub fn new(registration_state: impl Into<String>, credential: serde_json::Value) -> Self {
        Self {
            registration_state: registration_state.into(),
            credential,
            app_uuid: None,
            nickname: None,
        }
    }

    /// Attach an explicit `app_uuid` scope to this registration completion.
    pub fn with_app_uuid(mut self, app_uuid: Uuid) -> Self {
        self.app_uuid = Some(app_uuid);
        self
    }

    /// Attach a human-readable nickname to the registered passkey.
    pub fn with_nickname(mut self, nickname: impl Into<String>) -> Self {
        self.nickname = Some(nickname.into());
        self
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct PasskeyRegistrationResult {
    pub credential_id: String,
    /// Stable UUID assigned to the stored passkey row, if returned by the server.
    #[serde(default)]
    pub credential_uuid: Option<Uuid>,
    /// Stored human-readable nickname for the passkey, if set.
    #[serde(default)]
    pub nickname: Option<String>,
    pub message: String,
}

/// Response from `POST /api/auth/passkey-signup/challenge`.
#[derive(Deserialize, Debug, Clone)]
pub struct PasskeySignupChallengeResponse {
    /// WebAuthn `CreationChallengeResponse`. Pass `challenge.publicKey` to
    /// `navigator.credentials.create({publicKey: ...})` in the browser.
    pub challenge: serde_json::Value,
    /// Short-lived JWT carrying the freshly minted `user_uuid` + `email`.
    /// Pass back to [`super::client::ButtrBaseClient::finalize_registration`]
    /// as `signup_token`.
    pub signup_token: String,
    /// Opaque server-signed registration state blob to round-trip alongside
    /// the browser's passkey attestation credential.
    pub registration_state: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PasskeyAuthChallenge {
    /// WebAuthn `RequestChallengeResponse`. Pass `challenge.publicKey` to
    /// `navigator.credentials.get({publicKey: ...})` in the browser.
    pub challenge: serde_json::Value,
    pub auth_state: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PasskeyAuthComplete {
    pub auth_state: String,
    /// WebAuthn `PublicKeyCredential` produced by the browser.
    pub credential: serde_json::Value,
}

/// Session tokens and identity returned by `POST /api/passkeys/authenticate/complete`.
#[derive(Deserialize, Debug, Clone)]
pub struct PasskeyAuthResult {
    /// Short-lived access JWT — use as `Authorization: Bearer <access_token>`.
    #[serde(alias = "token")]
    pub access_token: String,
    /// Long-lived refresh token for session renewal.
    #[serde(default)]
    pub refresh_token: String,
    /// OAuth2 token type (typically `"Bearer"`).
    #[serde(default = "default_bearer_token_type")]
    pub token_type: String,
    /// Access-token lifetime in seconds.
    #[serde(default)]
    pub expires_in: i64,
    /// Authenticated user's UUID.
    pub user_uuid: Uuid,
    /// Optional server session UUID when returned by the backend.
    #[serde(default)]
    pub session_id: Option<Uuid>,
}

/// A single row returned by `GET /api/v1/me/passkeys` and
/// `PATCH /api/v1/me/passkeys/{credential_uuid}`.
///
/// `credential_id_prefix` is the first 12 characters of the WebAuthn
/// credential ID — enough to disambiguate in a dashboard table without
/// exposing the full identifier.
#[derive(Deserialize, Debug, Clone)]
pub struct PasskeyListItem {
    pub credential_uuid: Uuid,
    pub credential_id_prefix: String,
    pub app_uuid: Option<Uuid>,
    pub nickname: Option<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Per-app WebAuthn relying-party configuration.
///
/// `rp_id` is the eTLD+1 the browser binds passkeys to (e.g. `app.example.com`).
/// `None` means the app falls back to the deployment-wide RP id from the
/// `BUTTRBASE_WEBAUTHN_RP_ID` env var. `rp_origins` lists every origin
/// permitted to ceremonies under this RP — a single app can serve
/// `https://app.example.com`, `https://staging.example.com`, and
/// `http://localhost:3001` without re-enrolling passkeys.
#[derive(Deserialize, Debug, Clone)]
pub struct AppRpConfig {
    pub app_uuid: Uuid,
    pub rp_id: Option<String>,
    pub rp_origins: Vec<String>,
}

/// Patch shape for `PATCH /api/v1/apps/{app_uuid}/rp-config`.
///
/// Fields default to `None` (omitted) — only the fields you set are updated.
/// To explicitly *clear* `rp_id` (revert to env fallback) the backend
/// accepts `{"rp_id": null}`.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct UpdateAppRpConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_origins: Option<Vec<String>>,
}

/// Backwards-compatible alias for [`UpdateAppRpConfig`].
pub type UpdateAppRpConfigRequest = UpdateAppRpConfig;

// ── Finance step-up (WebAuthn passkey step-up for high-risk finance actions) ─

/// Request body for `POST /api/v1/finance/step-up/begin`.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct FinanceStepUpBegin {
    /// Optional disbursement identifier bound to the step-up ceremony.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disbursement_id: Option<String>,
    /// Optional disbursement amount in minor currency units (e.g. cents)
    /// bound to the step-up ceremony.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_minor: Option<i64>,
    /// Optional application UUID. When `None`,
    /// [`super::client::ButtrBaseClient::finance_step_up_begin`] falls back to
    /// the client's configured `app_uuid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_uuid: Option<Uuid>,
}

/// Challenge returned by `POST /api/v1/finance/step-up/begin`.
#[derive(Deserialize, Debug, Clone)]
pub struct FinanceStepUpChallenge {
    /// WebAuthn `RequestChallengeResponse`. Pass `challenge.publicKey` to
    /// `navigator.credentials.get({publicKey: ...})` in the browser.
    pub challenge: serde_json::Value,
    /// Opaque server-signed step-up state blob; pass back unchanged to
    /// [`super::client::ButtrBaseClient::finance_step_up_complete`].
    pub step_up_state: String,
    /// Optional challenge lifetime in seconds, if returned by the server.
    #[serde(default)]
    pub expires_in: Option<i64>,
    /// Optional challenge expiry in Unix-epoch seconds (accepts integer epoch
    /// seconds or RFC 3339 strings).
    #[serde(default, deserialize_with = "deserialize_optional_unix_ts")]
    pub expires_at: Option<i64>,
    /// Optional disbursement identifier echoed by the server.
    #[serde(default)]
    pub disbursement_id: Option<String>,
    /// Optional amount in minor units echoed by the server.
    #[serde(default)]
    pub amount_minor: Option<i64>,
}

/// Request body for `POST /api/v1/finance/step-up/complete`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FinanceStepUpComplete {
    /// Opaque state blob returned by
    /// [`super::client::ButtrBaseClient::finance_step_up_begin`].
    pub step_up_state: String,
    /// WebAuthn `PublicKeyCredential` assertion produced by the browser.
    pub credential: serde_json::Value,
}

#[derive(Deserialize)]
struct FinanceStepUpResultWire {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    step_up_token: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_unix_ts")]
    step_up_expires_at: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_optional_unix_ts")]
    step_up_until: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_optional_unix_ts")]
    expires_at: Option<i64>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    step_up_factor: Option<String>,
    #[serde(default)]
    factor: Option<String>,
    #[serde(default)]
    verified: Option<bool>,
    #[serde(default)]
    disbursement_id: Option<String>,
    #[serde(default)]
    amount_minor: Option<i64>,
    #[serde(default)]
    credential_uuid: Option<Uuid>,
}

/// Result returned by `POST /api/v1/finance/step-up/complete`.
#[derive(Deserialize, Debug, Clone)]
#[serde(from = "FinanceStepUpResultWire")]
pub struct FinanceStepUpResult {
    /// Fresh short-lived step-up access token carrying verified step-up claims.
    /// Populated from `access_token` or `step_up_token`.
    pub access_token: String,
    /// Step-up token string (populated from `step_up_token` or `access_token`).
    pub step_up_token: Option<String>,
    /// Unix-epoch seconds at which the step-up window closes (resolved from
    /// `step_up_expires_at`, `step_up_until`, or `expires_at`).
    pub step_up_expires_at: Option<i64>,
    /// Step-up window lifetime in seconds, if returned.
    pub expires_in: Option<i64>,
    /// Step-up factor proven by the ceremony (e.g. `"passkey"`, `"mfa_2fa"`).
    pub step_up_factor: Option<String>,
    /// Whether the WebAuthn step-up assertion verified (defaults to `true` on 2xx).
    pub verified: bool,
    /// Disbursement identifier bound to this step-up ceremony, if present.
    pub disbursement_id: Option<String>,
    /// Amount in minor currency units bound to this step-up ceremony, if present.
    pub amount_minor: Option<i64>,
    /// Credential UUID used to complete the step-up assertion, if returned.
    pub credential_uuid: Option<Uuid>,
}

impl From<FinanceStepUpResultWire> for FinanceStepUpResult {
    fn from(w: FinanceStepUpResultWire) -> Self {
        let access_token = w
            .access_token
            .clone()
            .or_else(|| w.step_up_token.clone())
            .unwrap_or_default();
        let step_up_token = w.step_up_token.or(w.access_token);
        let step_up_expires_at = w.step_up_expires_at.or(w.step_up_until).or(w.expires_at);
        let step_up_factor = w.step_up_factor.or(w.factor);
        Self {
            access_token,
            step_up_token,
            step_up_expires_at,
            expires_in: w.expires_in,
            step_up_factor,
            verified: w.verified.unwrap_or(true),
            disbursement_id: w.disbursement_id,
            amount_minor: w.amount_minor,
            credential_uuid: w.credential_uuid,
        }
    }
}

// ── HumChat Connect: bilateral org connections ───────────────────────────────
//
// Wire contract matches the org-connections API (`/api/v1/orgs/{org}/...` and
// `/api/v1/connect/resolve-target`). These types carry link governance only.
// They do not describe internal rooms, breakout chats, or synthesis, and a
// negative membership or guest-fallback answer omits user identity.

/// Lifecycle of a bilateral HumChat Connect link between two organisations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgConnectionStatus {
    /// Invite sent; the target organisation has not accepted.
    Pending,
    /// Both organisations have an active link.
    Active,
    /// Either organisation revoked the link. Access stops immediately.
    Revoked,
    /// The target organisation declined the invite.
    Declined,
}

impl OrgConnectionStatus {
    /// API wire value: `pending`, `active`, `revoked`, or `declined`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Declined => "declined",
        }
    }
}

/// Who may open a HumChat Connect invite for the initiator organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectHandshakePolicy {
    /// Only organisation admins may invite another org.
    AdminsOnly,
    /// Members may request a link; an admin of the target org still accepts.
    MemberRequest,
    /// Auto-activate when the initiator's domain is on the target allowlist.
    Open,
}

impl ConnectHandshakePolicy {
    /// API wire value: `admins_only`, `member_request`, or `open`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdminsOnly => "admins_only",
            Self::MemberRequest => "member_request",
            Self::Open => "open",
        }
    }
}

/// How much of an external room remains after the live session.
///
/// This governs the shared Connect channel only. It does not grant access to
/// the other organisation's internal rooms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalChatPolicy {
    /// The shared channel is kept after the session ends.
    ConnectPersistent,
    /// A read-only archive of the shared channel is kept. New posts stop.
    ReadonlyArchive,
    /// Nothing from the shared channel is retained after the live session.
    SessionOnly,
}

impl ExternalChatPolicy {
    /// API wire value: `connect_persistent`, `readonly_archive`, or `session_only`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConnectPersistent => "connect_persistent",
            Self::ReadonlyArchive => "readonly_archive",
            Self::SessionOnly => "session_only",
        }
    }
}

/// Monitor Wall ceiling for external observers of a Connect channel.
///
/// The server may apply a stricter effective ceiling than the value stored on
/// a link. It never loosens one. This ceiling does not expose internal-only
/// rooms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorPrivacyCeiling {
    /// External monitors see a presence pulse only, not channel content.
    PulseOnly,
    /// Listening is allowed and a visible badge shows that monitoring.
    ListenWithBadge,
    /// No silent listen. An observer must knock first.
    KnockOnly,
}

impl MonitorPrivacyCeiling {
    /// API wire value: `pulse_only`, `listen_with_badge`, or `knock_only`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PulseOnly => "pulse_only",
            Self::ListenWithBadge => "listen_with_badge",
            Self::KnockOnly => "knock_only",
        }
    }
}

/// Bilateral link returned by invite, accept, and revoke.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgConnection {
    pub connection_id: Uuid,
    pub initiator_org_uuid: Uuid,
    pub target_org_uuid: Uuid,
    pub target_domain: String,
    pub status: OrgConnectionStatus,
    pub handshake_policy: ConnectHandshakePolicy,
    pub default_external_chat_policy: ExternalChatPolicy,
    pub dlp_watermarked: bool,
    /// When true, relay memory for this link stays isolated from each org's
    /// internal memory. The SDK does not read or merge that memory.
    pub relay_memory_isolated: bool,
    pub invited_by_user_uuid: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_by_user_uuid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by_user_uuid: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// One counterparty row in `GET /api/v1/orgs/{org_uuid}/connections`.
///
/// `org_uuid` / `org_name` / `verified_domain` describe the other organisation
/// on the link, not an individual user. Governance flags are the effective
/// values (they may be stricter than the snapshot stored on the row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgConnectionListItem {
    pub connection_id: Uuid,
    pub org_uuid: Uuid,
    pub org_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_domain: Option<String>,
    pub status: OrgConnectionStatus,
    pub dlp_watermarked: bool,
    pub relay_memory_isolated: bool,
    pub default_external_chat_policy: ExternalChatPolicy,
    pub monitor_privacy_ceiling: MonitorPrivacyCeiling,
}

/// Active, pending, and recently revoked links visible to one organisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OrgConnectionList {
    #[serde(default)]
    pub active: Vec<OrgConnectionListItem>,
    #[serde(default)]
    pub pending_incoming: Vec<OrgConnectionListItem>,
    #[serde(default)]
    pub pending_outgoing: Vec<OrgConnectionListItem>,
    #[serde(default)]
    pub recently_revoked: Vec<OrgConnectionListItem>,
}

/// Org-wide Connect policy, including the Monitor Wall ceiling.
///
/// `configured` is false when the organisation has no stored row and these
/// are the fail-safe defaults (admins only, knock only, session only, DLP and
/// relay isolation on).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgConnectPolicy {
    pub org_uuid: Uuid,
    pub handshake_policy: ConnectHandshakePolicy,
    pub monitor_privacy_ceiling: MonitorPrivacyCeiling,
    pub allowed_domains: Vec<String>,
    pub default_external_chat_policy: ExternalChatPolicy,
    pub enforce_dlp_watermark: bool,
    pub isolate_relay_memory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    pub configured: bool,
}

/// Body for `POST /api/v1/orgs/{org_uuid}/connections/invite`.
///
/// Provide `target_org_uuid`, `target_domain`, or both. The server rejects a
/// body that names neither. `target_domain` must be a verified domain of the
/// target organisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteOrgConnectionRequest<'a> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_org_uuid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_domain: Option<&'a str>,
}

impl<'a> InviteOrgConnectionRequest<'a> {
    /// Invite a known organisation by its UUID.
    pub fn for_org(target_org_uuid: Uuid) -> Self {
        Self {
            target_org_uuid: Some(target_org_uuid),
            target_domain: None,
        }
    }

    /// Invite the organisation that has verified `target_domain`.
    pub fn for_domain(target_domain: &'a str) -> Self {
        Self {
            target_org_uuid: None,
            target_domain: Some(target_domain),
        }
    }
}

/// Body for `PUT /api/v1/orgs/{org_uuid}/connect-policy`.
///
/// Every field is required. This replaces the org policy; it does not patch it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOrgConnectPolicyRequest {
    pub handshake_policy: ConnectHandshakePolicy,
    pub monitor_privacy_ceiling: MonitorPrivacyCeiling,
    pub allowed_domains: Vec<String>,
    pub default_external_chat_policy: ExternalChatPolicy,
    pub enforce_dlp_watermark: bool,
    pub isolate_relay_memory: bool,
}

/// Authoritative cross-org membership check.
///
/// A negative answer is exactly `{"verified":false}` and carries no org or
/// user fields. `verified: true` means the host and external organisations
/// have an **active** bilateral link and `user_uuid` is an active member of
/// the external organisation. It does not reveal internal rooms or whether a
/// non-member account exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedMemberVerification {
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_uuid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlp_watermarked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_memory_isolated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_privacy_ceiling: Option<MonitorPrivacyCeiling>,
}

/// Privacy-preserving discovery of a Connect target.
///
/// `GuestFallback` is the answer for every input that is not a verified
/// organisation domain, including an unknown person at a known domain. It
/// does not say whether that person has an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectTargetResolution {
    /// A verified ButtrBase organisation owns this domain.
    VerifiedOrg {
        org_uuid: Uuid,
        org_name: String,
        verified_domain: String,
    },
    /// No verified organisation. No user or domain identity is included.
    GuestFallback,
}

// ── Org administration: sessions, members, access, roles ─────────────────────
//
// Wire shapes for the org admin surface:
//   /api/admin/orgs/{org_uuid}/sessions[/revoke-all]
//   /api/admin/orgs/{org_uuid}/users/{user_uuid}/sessions/revoke-all
//   /api/v2/organizations/{org_uuid}/members[/{user_uuid}[/permissions]]
//   /api/v2/organizations/{org_uuid}/{ownership,leave,roles[/{role_id}]}
//   /api/organizations/{org_uuid}/access
//   /api/auth/organizations/lookup

/// One live sign-in session, as listed by
/// `GET /api/admin/orgs/{org_uuid}/sessions`.
///
/// `session_id` is the session's `jti`, the handle a revoke takes. Nothing
/// here can be used to forge a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSession {
    pub session_id: String,
    pub user_uuid: Uuid,
    #[serde(default)]
    pub org_uuid: Option<Uuid>,
    #[serde(default)]
    pub app_uuid: Option<Uuid>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Sign-in method that minted the session (`otp`, `passkey`, …).
    #[serde(default)]
    pub method: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// True for the session the listing request itself was made with.
    #[serde(default)]
    pub current: bool,
}

/// What a session revoke-all did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRevokeOutcome {
    /// Number of sessions ended.
    #[serde(default)]
    pub revoked: usize,
    /// Session ids (`jti`s) that were ended. A session the server could not
    /// revoke is left out, so this can be compared against a listing.
    #[serde(default)]
    pub sessions: Vec<String>,
    /// The caller's own session, when the server kept it alive.
    #[serde(default)]
    pub kept: Option<String>,
}

/// One row of the org roster (`GET /api/v2/organizations/{org_uuid}/members`).
///
/// Every field is defaulted: admin-only metadata (`last_login`,
/// `deactivated_at`) is redacted for non-admin callers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgMember {
    #[serde(default)]
    pub user_uuid: Option<Uuid>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub fullname: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    /// Org-scoped role. `None` on legacy rows, which the server treats as
    /// `member`.
    #[serde(default)]
    pub role: Option<String>,
    /// `"active"` or `"inactive"`.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub deactivated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_login: Option<DateTime<Utc>>,
}

/// Body for `PATCH /api/v2/organizations/{org_uuid}/members/{user_uuid}`.
///
/// Fields left `None` are omitted from the body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOrgMemberRequest {
    /// New org role: `member`, `admin`, `owner`, or a workspace role name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// `false` deactivates the member, `true` reactivates them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
}

/// Body for `POST /api/v2/organizations/{org_uuid}/ownership`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOwnershipRequest {
    /// Active member who becomes the owner. Must not be the caller.
    pub new_owner_uuid: Uuid,
    /// Role the caller drops to: `"admin"` or `"member"`. `None` lets the
    /// server apply its default (`"admin"`).
    #[serde(default)]
    pub previous_owner_role: Option<String>,
}

/// Result of an ownership transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOwnershipResult {
    pub transferred: bool,
    pub org_uuid: Uuid,
    pub new_owner_uuid: Uuid,
    #[serde(default)]
    pub previous_owner_uuid: Option<Uuid>,
    #[serde(default)]
    pub previous_owner_role: Option<String>,
}

/// Result of `POST /api/v2/organizations/{org_uuid}/leave`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaveOrgResult {
    pub left: bool,
    pub org_uuid: Uuid,
}

/// Live, org-scoped authorization for the caller
/// (`GET /api/organizations/{org_uuid}/access`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgAccess {
    /// The caller: a person's `user_uuid`, or an app's service-principal uuid.
    pub user_uuid: Uuid,
    pub org_uuid: Uuid,
    /// Org role. `None` for an app principal, which is not a member.
    #[serde(default)]
    pub role: Option<String>,
    /// Effective permission scopes, sorted.
    pub permissions: Vec<String>,
    /// This caller's accepted invitations to the org.
    #[serde(default)]
    pub accepted_invitation_ids: Vec<i32>,
    /// `"user"` or `"app"`.
    #[serde(default)]
    pub actor_type: Option<String>,
    /// Credential display name. Apps only.
    #[serde(default)]
    pub app_name: Option<String>,
}

/// Organisations an email belongs to within one app
/// (`POST /api/auth/organizations/lookup`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgLookupResult {
    /// Org names, in the same order as `details`.
    #[serde(default)]
    pub list: Vec<String>,
    #[serde(default)]
    pub details: Vec<OrgLookupEntry>,
}

/// One organisation in an [`OrgLookupResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgLookupEntry {
    pub org_uuid: Uuid,
    #[serde(default)]
    pub name: String,
}

/// Tenant-scoped workspace role (`/api/v2/organizations/{org_uuid}/roles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRole {
    pub id: i32,
    pub name: String,
    /// Permission scopes the role grants, e.g. `humchat:files:download`.
    #[serde(alias = "scopes")]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub product_id: Option<i32>,
}

/// Body for `POST /api/v2/organizations/{org_uuid}/roles`.
///
/// `name` must not be a built-in role (`owner`, `admin`, `manager`, `member`,
/// `viewer`, `guest`). Permissions use `namespace:resource:action`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOrgRoleRequest {
    pub name: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Body for `PATCH /api/v2/organizations/{org_uuid}/roles/{role_id}`.
///
/// Fields left `None` are omitted from the body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOrgRoleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Per-member permission overrides on top of the member's role. Body for
/// `PUT /api/v2/organizations/{org_uuid}/members/{user_uuid}/permissions`.
///
/// `allow` adds scopes; `deny` removes them even when the base role or a
/// wildcard grants them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberPermissionOverrides {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

/// A member's permission overrides, as returned by GET and PUT
/// `/api/v2/organizations/{org_uuid}/members/{user_uuid}/permissions`.
///
/// `allow` and `deny` are required so a response in an unexpected shape is
/// an error, not an empty override set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberPermissions {
    #[serde(default)]
    pub org_uuid: Option<Uuid>,
    #[serde(default)]
    pub user_uuid: Option<Uuid>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

// ── Backwards compatibility / Legacy structures ──────────────────────────────

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct User {
    pub id: i32,
    pub user_uuid: String,
    pub email: String,
    pub org_uuid: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LoginResponse {
    pub access_token: Option<String>,
    pub user: User,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EntitlementCheckResponseLegacy {
    #[serde(alias = "allowed", alias = "granted")]
    pub allowed: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json;
    use uuid::Uuid;

    // ── Environment ────────────────────────────────────────────────────────

    #[test]
    fn test_environment_as_str() {
        assert_eq!(Environment::Live.as_str(), "live");
        assert_eq!(Environment::Sandbox.as_str(), "sandbox");
    }

    #[test]
    fn test_environment_display() {
        assert_eq!(format!("{}", Environment::Live), "live");
        assert_eq!(format!("{}", Environment::Sandbox), "sandbox");
    }

    #[test]
    fn test_environment_is_sandbox() {
        assert!(Environment::Sandbox.is_sandbox());
        assert!(!Environment::Live.is_sandbox());
    }

    #[test]
    fn test_environment_from_client_id() {
        assert_eq!(
            Environment::from_client_id("bb_test_foo"),
            Environment::Sandbox
        );
        assert_eq!(
            Environment::from_client_id("bb_live_foo"),
            Environment::Live
        );
        assert_eq!(Environment::from_client_id("other"), Environment::Live);
    }

    #[test]
    fn test_environment_copy() {
        let e = Environment::Live;
        let e2 = e;
        assert_eq!(e, e2);
    }

    // ── TokenPair ──────────────────────────────────────────────────────────

    #[test]
    fn test_token_pair_full() {
        let uid = Uuid::nil();
        let json = format!(
            r#"{{"token":"acc","refresh_token":"ref","user_uuid":"{}"}}"#,
            uid
        );
        let pair: TokenPair = serde_json::from_str(&json).unwrap();
        assert_eq!(pair.token, "acc");
        assert_eq!(pair.refresh_token, Some("ref".to_string()));
        assert_eq!(pair.user_uuid, Some(uid));
    }

    #[test]
    fn test_token_pair_minimal() {
        let json = r#"{"token":"acc","user_uuid":null}"#;
        let pair: TokenPair = serde_json::from_str(json).unwrap();
        assert_eq!(pair.token, "acc");
        assert!(pair.refresh_token.is_none());
    }

    // ── AccessToken ────────────────────────────────────────────────────────

    #[test]
    fn test_access_token_deserialize() {
        let json = r#"{"token":"new_acc","refresh_token":"new_ref"}"#;
        let at: AccessToken = serde_json::from_str(json).unwrap();
        assert_eq!(at.token, "new_acc");
        assert_eq!(at.refresh_token, Some("new_ref".to_string()));
    }

    #[test]
    fn test_access_token_no_refresh() {
        let json = r#"{"token":"new_acc","refresh_token":null}"#;
        let at: AccessToken = serde_json::from_str(json).unwrap();
        assert!(at.refresh_token.is_none());
    }

    // ── EntitlementResult ──────────────────────────────────────────────────

    #[test]
    fn test_entitlement_result_granted() {
        let json = r#"{"granted":true,"reason":null}"#;
        let er: EntitlementResult = serde_json::from_str(json).unwrap();
        assert!(er.granted);
        assert!(er.reason.is_none());
    }

    #[test]
    fn test_entitlement_result_denied_with_reason() {
        let json = r#"{"granted":false,"reason":"plan_limit"}"#;
        let er: EntitlementResult = serde_json::from_str(json).unwrap();
        assert!(!er.granted);
        assert_eq!(er.reason, Some("plan_limit".to_string()));
    }

    // ── EffectiveEntitlement ───────────────────────────────────────────────

    #[test]
    fn test_effective_entitlement_deserialize() {
        let json = r#"{"feature_key":"feat_a","granted":true}"#;
        let ee: EffectiveEntitlement = serde_json::from_str(json).unwrap();
        assert_eq!(ee.feature_key, "feat_a");
        assert!(ee.granted);
        assert!(ee.reason.is_none());
    }

    // ── WalletSummary ──────────────────────────────────────────────────────

    #[test]
    fn test_wallet_summary_full() {
        let json = r#"{"balance_cents":5000,"budget_limit_cents":10000,"budget_period":"monthly"}"#;
        let ws: WalletSummary = serde_json::from_str(json).unwrap();
        assert_eq!(ws.balance_cents, 5000);
        assert_eq!(ws.budget_limit_cents, Some(10000));
        assert_eq!(ws.budget_period, Some("monthly".to_string()));
    }

    #[test]
    fn test_wallet_summary_no_budget() {
        let json = r#"{"balance_cents":100,"budget_limit_cents":null,"budget_period":null}"#;
        let ws: WalletSummary = serde_json::from_str(json).unwrap();
        assert!(ws.budget_limit_cents.is_none());
        assert!(ws.budget_period.is_none());
    }

    // ── WalletTransaction ──────────────────────────────────────────────────

    #[test]
    fn test_wallet_transaction_deserialize() {
        let json = r#"{"id":1,"kind":"deposit","amount_cents":1000,"description":"Top-up","created_at":"2024-01-01"}"#;
        let wt: WalletTransaction = serde_json::from_str(json).unwrap();
        assert_eq!(wt.id, 1);
        assert_eq!(wt.kind, "deposit");
        assert_eq!(wt.amount_cents, 1000);
    }

    // ── SubscriptionItem ───────────────────────────────────────────────────

    #[test]
    fn test_subscription_item_deserialize() {
        let uid = Uuid::nil();
        let json = format!(
            r#"{{"id":1,"user_uuid":"{}","price_id":5,"provider":"stripe","provider_subscription_id":"sub_xxx","status":"active","created_at":"2024-01-01","updated_at":"2024-01-01"}}"#,
            uid
        );
        let sub: SubscriptionItem = serde_json::from_str(&json).unwrap();
        assert_eq!(sub.id, 1);
        assert_eq!(sub.provider, "stripe");
        assert_eq!(sub.status, "active");
    }

    // ── PricingPreviewRequest ──────────────────────────────────────────────

    #[test]
    fn test_pricing_preview_request_minimal_serialize() {
        let req = PricingPreviewRequest {
            price_id: 1,
            coupon_code: None,
            seats: None,
            country: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"price_id\":1"));
        assert!(!json.contains("coupon_code"));
        assert!(!json.contains("seats"));
    }

    #[test]
    fn test_pricing_preview_request_full_serialize() {
        let req = PricingPreviewRequest {
            price_id: 2,
            coupon_code: Some("SAVE10".to_string()),
            seats: Some(5),
            country: Some("US".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("SAVE10"));
        assert!(json.contains("\"seats\":5"));
        assert!(json.contains("US"));
    }

    // ── PricingPreview ─────────────────────────────────────────────────────

    #[test]
    fn test_pricing_preview_deserialize() {
        let json = r#"{"amount_cents":999,"currency":"USD","discount_cents":null,"tax_cents":100,"final_cents":1099,"region_resolved":"us-east"}"#;
        let pp: PricingPreview = serde_json::from_str(json).unwrap();
        assert_eq!(pp.amount_cents, 999);
        assert_eq!(pp.currency, "USD");
        assert_eq!(pp.final_cents, 1099);
        assert_eq!(pp.region_resolved, Some("us-east".to_string()));
    }

    // ── CheckoutSessionRequest ─────────────────────────────────────────────

    #[test]
    fn test_checkout_session_request_serialize() {
        let req = CheckoutSessionRequest {
            price_id: 1,
            quote_id: Some("q-123".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"price_id\":1"));
        assert!(json.contains("q-123"));
    }

    #[test]
    fn test_checkout_session_request_no_quote() {
        let req = CheckoutSessionRequest {
            price_id: 2,
            quote_id: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(!json.contains("quote_id"));
    }

    // ── CheckoutSession ────────────────────────────────────────────────────

    #[test]
    fn test_checkout_session_deserialize() {
        let json = r#"{"payment_url":"https://pay.example.com","session_id":"sess_1","provider":"stripe"}"#;
        let cs: CheckoutSession = serde_json::from_str(json).unwrap();
        assert_eq!(cs.provider, "stripe");
        assert_eq!(cs.session_id, Some("sess_1".to_string()));
    }

    // ── UsageEvent ─────────────────────────────────────────────────────────

    #[test]
    fn test_usage_event_minimal_serialize() {
        let event = UsageEvent {
            metric: "api_calls".to_string(),
            quantity: 1.0,
            org_uuid: None,
            app_uuid: None,
            timestamp: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("api_calls"));
        assert!(json.contains("1.0"));
        assert!(!json.contains("org_uuid"));
    }

    #[test]
    fn test_usage_event_full_serialize() {
        let uuid = Uuid::nil();
        let event = UsageEvent {
            metric: "storage_gb".to_string(),
            quantity: 2.5,
            org_uuid: Some(uuid),
            app_uuid: Some(uuid),
            timestamp: Some("2024-01-01T00:00:00Z".to_string()),
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("storage_gb"));
        assert!(json.contains("2.5"));
        assert!(json.contains("2024-01-01"));
    }

    // ── AnalyticsEvent ─────────────────────────────────────────────────────

    #[test]
    fn test_analytics_event_minimal() {
        let event = AnalyticsEvent {
            event_type: "click".to_string(),
            properties: None,
            timestamp: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("click"));
        assert!(!json.contains("properties"));
    }

    #[test]
    fn test_analytics_event_with_properties() {
        let event = AnalyticsEvent {
            event_type: "page_view".to_string(),
            properties: Some(serde_json::json!({"page": "/home"})),
            timestamp: Some("2024-01-01T00:00:00Z".to_string()),
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("/home"));
        assert!(json.contains("2024-01-01"));
    }

    // ── TeamItem ───────────────────────────────────────────────────────────

    #[test]
    fn test_team_item_deserialize() {
        let uid = Uuid::nil();
        let json = format!(
            r#"{{"id":1,"team_uuid":"{}","org_uuid":"org-1","name":"Engineering","description":null}}"#,
            uid
        );
        let team: TeamItem = serde_json::from_str(&json).unwrap();
        assert_eq!(team.id, 1);
        assert_eq!(team.name, "Engineering");
        assert!(team.description.is_none());
    }

    #[test]
    fn test_team_item_with_description() {
        let uid = Uuid::nil();
        let json = format!(
            r#"{{"id":2,"team_uuid":"{}","org_uuid":"org-2","name":"Design","description":"UX team"}}"#,
            uid
        );
        let team: TeamItem = serde_json::from_str(&json).unwrap();
        assert_eq!(team.description, Some("UX team".to_string()));
    }

    // ── AppEntry ───────────────────────────────────────────────────────────

    #[test]
    fn test_app_entry_deserialize() {
        let uid = Uuid::nil();
        let json = format!(
            r#"{{"app_uuid":"{}","app_name":"MySaaS","role":"admin"}}"#,
            uid
        );
        let app: AppEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(app.app_name, "MySaaS");
        assert_eq!(app.role, Some("admin".to_string()));
    }

    // ── AppCredentialInfo ──────────────────────────────────────────────────

    #[test]
    fn test_app_credential_info_deserialize() {
        let json = r#"{"environment":"live","client_id":"bb_live_cid","client_secret_prefix":"bb_live_sk","is_active":true,"created_at":"2024-01-01","rotated_at":null}"#;
        let info: AppCredentialInfo = serde_json::from_str(json).unwrap();
        assert_eq!(info.environment, "live");
        assert!(info.is_active);
        assert!(info.rotated_at.is_none());
    }

    // ── AppCredentialsResponse ─────────────────────────────────────────────

    #[test]
    fn test_app_credentials_response_deserialize() {
        let json = r#"{"app_name":"MySaaS","sandbox_enabled":true,"live":null,"sandbox":null}"#;
        let resp: AppCredentialsResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.app_name, "MySaaS");
        assert!(resp.sandbox_enabled);
        assert!(resp.live.is_none());
    }

    // ── OrgEntry ───────────────────────────────────────────────────────────

    #[test]
    fn test_org_entry_deserialize() {
        let uid = Uuid::nil();
        let json = format!(
            r#"{{"org_uuid":"{}","org_name":"ACME","role":"owner"}}"#,
            uid
        );
        let org: OrgEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(org.org_name, "ACME");
        assert_eq!(org.role, Some("owner".to_string()));
    }

    // ── Invoice ────────────────────────────────────────────────────────────

    #[test]
    fn test_invoice_deserialize() {
        let json = r#"{"id":1,"user_id":2,"subscription_id":null,"provider":"stripe","provider_invoice_id":"inv_1","amount":999,"status":"paid","invoice_pdf_url":"https://pdf.example.com","created_at":"2024-01-01","updated_at":"2024-01-01"}"#;
        let inv: Invoice = serde_json::from_str(json).unwrap();
        assert_eq!(inv.provider, "stripe");
        assert_eq!(inv.amount, 999);
        assert_eq!(inv.status, "paid");
        assert!(inv.subscription_id.is_none());
    }
}

#[cfg(test)]
mod connect_serde_tests {
    use super::*;

    fn round_trip<T>(value: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        let json = serde_json::to_string(value).unwrap();
        let parsed: T = serde_json::from_str(&json).unwrap();
        assert_eq!(&parsed, value);
        parsed
    }

    #[test]
    fn status_and_policy_enums_use_snake_case_wire_values() {
        let cases = [
            (OrgConnectionStatus::Pending, "pending"),
            (OrgConnectionStatus::Active, "active"),
            (OrgConnectionStatus::Revoked, "revoked"),
            (OrgConnectionStatus::Declined, "declined"),
        ];
        for (value, wire) in cases {
            assert_eq!(value.as_str(), wire);
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            let parsed: OrgConnectionStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, value);
        }

        assert_eq!(
            serde_json::to_string(&ConnectHandshakePolicy::AdminsOnly).unwrap(),
            "\"admins_only\""
        );
        assert_eq!(
            serde_json::to_string(&ConnectHandshakePolicy::MemberRequest).unwrap(),
            "\"member_request\""
        );
        assert_eq!(
            serde_json::to_string(&ConnectHandshakePolicy::Open).unwrap(),
            "\"open\""
        );
        assert_eq!(
            serde_json::to_string(&ExternalChatPolicy::ConnectPersistent).unwrap(),
            "\"connect_persistent\""
        );
        assert_eq!(
            serde_json::to_string(&ExternalChatPolicy::ReadonlyArchive).unwrap(),
            "\"readonly_archive\""
        );
        assert_eq!(
            serde_json::to_string(&ExternalChatPolicy::SessionOnly).unwrap(),
            "\"session_only\""
        );
        assert_eq!(
            serde_json::to_string(&MonitorPrivacyCeiling::PulseOnly).unwrap(),
            "\"pulse_only\""
        );
        assert_eq!(
            serde_json::to_string(&MonitorPrivacyCeiling::ListenWithBadge).unwrap(),
            "\"listen_with_badge\""
        );
        assert_eq!(
            serde_json::to_string(&MonitorPrivacyCeiling::KnockOnly).unwrap(),
            "\"knock_only\""
        );
    }

    #[test]
    fn unknown_status_is_rejected() {
        let err = serde_json::from_str::<OrgConnectionStatus>("\"internal_only\"").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown variant") || msg.contains("internal_only"));
    }

    #[test]
    fn org_connection_round_trip_omits_unset_actors() {
        let created = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let conn = OrgConnection {
            connection_id: Uuid::from_u128(1),
            initiator_org_uuid: Uuid::from_u128(2),
            target_org_uuid: Uuid::from_u128(3),
            target_domain: "partner.example".into(),
            status: OrgConnectionStatus::Pending,
            handshake_policy: ConnectHandshakePolicy::AdminsOnly,
            default_external_chat_policy: ExternalChatPolicy::SessionOnly,
            dlp_watermarked: true,
            relay_memory_isolated: true,
            invited_by_user_uuid: Uuid::from_u128(4),
            accepted_by_user_uuid: None,
            revoked_by_user_uuid: None,
            created_at: created,
            updated_at: created,
            revoked_at: None,
        };
        let json = serde_json::to_value(&conn).unwrap();
        assert!(json.get("accepted_by_user_uuid").is_none());
        assert!(json.get("revoked_at").is_none());
        assert_eq!(json["status"], "pending");
        assert_eq!(json["handshake_policy"], "admins_only");
        assert_eq!(json["default_external_chat_policy"], "session_only");
        round_trip(&conn);
    }

    #[test]
    fn invite_request_omits_the_unset_target() {
        let by_domain = InviteOrgConnectionRequest::for_domain("partner.example");
        let json = serde_json::to_value(&by_domain).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"target_domain": "partner.example"})
        );

        let by_org = InviteOrgConnectionRequest::for_org(Uuid::from_u128(9));
        let json = serde_json::to_value(&by_org).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"target_org_uuid": Uuid::from_u128(9)})
        );
        assert!(json.get("target_domain").is_none());
    }

    #[test]
    fn policy_update_round_trip_requires_every_field() {
        let req = UpdateOrgConnectPolicyRequest {
            handshake_policy: ConnectHandshakePolicy::Open,
            monitor_privacy_ceiling: MonitorPrivacyCeiling::KnockOnly,
            allowed_domains: vec!["acme.example".into()],
            default_external_chat_policy: ExternalChatPolicy::ReadonlyArchive,
            enforce_dlp_watermark: true,
            isolate_relay_memory: true,
        };
        let parsed = round_trip(&req);
        assert_eq!(parsed.allowed_domains, vec!["acme.example".to_string()]);
        let err =
            serde_json::from_str::<UpdateOrgConnectPolicyRequest>(r#"{"handshake_policy":"open"}"#)
                .unwrap_err();
        assert!(err.to_string().contains("missing field"));
    }

    #[test]
    fn negative_member_verification_carries_no_org_or_user_fields() {
        let parsed: ConnectedMemberVerification =
            serde_json::from_str(r#"{"verified":false}"#).unwrap();
        assert!(!parsed.verified);
        assert!(parsed.org_uuid.is_none());
        assert!(parsed.org_name.is_none());
        assert!(parsed.verified_domain.is_none());
        assert!(parsed.dlp_watermarked.is_none());
        assert!(parsed.relay_memory_isolated.is_none());
        assert!(parsed.monitor_privacy_ceiling.is_none());
        let json = serde_json::to_value(&parsed).unwrap();
        assert_eq!(json, serde_json::json!({"verified": false}));
    }

    #[test]
    fn positive_member_verification_round_trip() {
        let body = serde_json::json!({
            "verified": true,
            "org_uuid": Uuid::from_u128(7),
            "org_name": "Partner",
            "verified_domain": "partner.example",
            "dlp_watermarked": true,
            "relay_memory_isolated": true,
            "monitor_privacy_ceiling": "knock_only"
        });
        let parsed: ConnectedMemberVerification = serde_json::from_value(body.clone()).unwrap();
        assert!(parsed.verified);
        assert_eq!(parsed.org_name.as_deref(), Some("Partner"));
        assert_eq!(
            parsed.monitor_privacy_ceiling,
            Some(MonitorPrivacyCeiling::KnockOnly)
        );
        assert_eq!(serde_json::to_value(&parsed).unwrap(), body);
    }

    #[test]
    fn guest_fallback_omits_org_and_user_identity() {
        let parsed: ConnectTargetResolution =
            serde_json::from_str(r#"{"kind":"guest_fallback"}"#).unwrap();
        assert_eq!(parsed, ConnectTargetResolution::GuestFallback);
        let json = serde_json::to_value(&parsed).unwrap();
        assert_eq!(json, serde_json::json!({"kind": "guest_fallback"}));
        assert!(json.get("org_uuid").is_none());
        assert!(json.get("org_name").is_none());
        assert!(json.get("verified_domain").is_none());
        assert!(json.get("email").is_none());
        assert!(json.get("user_uuid").is_none());
    }

    #[test]
    fn guest_fallback_ignores_null_identity_fields() {
        let parsed: ConnectTargetResolution = serde_json::from_str(
            r#"{"kind":"guest_fallback","org_uuid":null,"org_name":null,"email":null}"#,
        )
        .unwrap();
        assert_eq!(parsed, ConnectTargetResolution::GuestFallback);
    }

    #[test]
    fn verified_org_resolution_round_trip() {
        let value = ConnectTargetResolution::VerifiedOrg {
            org_uuid: Uuid::from_u128(11),
            org_name: "Acme".into(),
            verified_domain: "acme.example".into(),
        };
        let json = serde_json::to_value(&value).unwrap();
        assert_eq!(json["kind"], "verified_org");
        assert_eq!(json["verified_domain"], "acme.example");
        round_trip(&value);
    }

    #[test]
    fn connection_list_groups_round_trip_and_defaults() {
        let item = OrgConnectionListItem {
            connection_id: Uuid::from_u128(21),
            org_uuid: Uuid::from_u128(22),
            org_name: "Partner".into(),
            verified_domain: Some("partner.example".into()),
            status: OrgConnectionStatus::Active,
            dlp_watermarked: true,
            relay_memory_isolated: true,
            default_external_chat_policy: ExternalChatPolicy::ConnectPersistent,
            monitor_privacy_ceiling: MonitorPrivacyCeiling::ListenWithBadge,
        };
        let list = OrgConnectionList {
            active: vec![item],
            pending_incoming: vec![],
            pending_outgoing: vec![],
            recently_revoked: vec![],
        };
        let parsed = round_trip(&list);
        assert_eq!(parsed.active.len(), 1);
        assert_eq!(parsed.active[0].org_name, "Partner");
        assert!(parsed.recently_revoked.is_empty());

        let empty: OrgConnectionList = serde_json::from_str("{}").unwrap();
        assert!(empty.active.is_empty());
        assert!(empty.pending_incoming.is_empty());
    }

    #[test]
    fn unconfigured_policy_round_trip() {
        let policy = OrgConnectPolicy {
            org_uuid: Uuid::from_u128(30),
            handshake_policy: ConnectHandshakePolicy::AdminsOnly,
            monitor_privacy_ceiling: MonitorPrivacyCeiling::KnockOnly,
            allowed_domains: vec![],
            default_external_chat_policy: ExternalChatPolicy::SessionOnly,
            enforce_dlp_watermark: true,
            isolate_relay_memory: true,
            updated_at: None,
            configured: false,
        };
        let json = serde_json::to_value(&policy).unwrap();
        assert_eq!(json["configured"], false);
        assert!(json.get("updated_at").is_none());
        round_trip(&policy);
    }

    // ── TokenPair.org_access ───────────────────────────────────────────────

    #[test]
    fn token_pair_org_access_absent_or_null_is_none() {
        let absent: TokenPair = serde_json::from_str(r#"{"token":"t"}"#).unwrap();
        assert!(absent.org_access.is_none());
        let null: TokenPair = serde_json::from_str(r#"{"token":"t","org_access":null}"#).unwrap();
        assert!(null.org_access.is_none());
    }

    #[test]
    fn token_pair_org_access_parses_role_and_permissions() {
        let pair: TokenPair = serde_json::from_str(
            r#"{"token":"t","org_access":{"role":"admin","permissions":["humchat:*"]}}"#,
        )
        .unwrap();
        let access = pair.org_access.unwrap();
        assert_eq!(access.role.as_deref(), Some("admin"));
        assert_eq!(access.permissions, vec!["humchat:*"]);
    }

    /// An additive hint must never turn a successful sign-in into an error.
    #[test]
    fn token_pair_malformed_org_access_does_not_fail_sign_in() {
        for raw in [
            r#"{"token":"t","org_access":"admin"}"#,
            r#"{"token":"t","org_access":{"permissions":"humchat:*"}}"#,
            r#"{"token":"t","org_access":[1,2]}"#,
        ] {
            let pair: TokenPair = serde_json::from_str(raw).unwrap();
            assert_eq!(pair.token, "t");
            assert!(pair.org_access.is_none(), "{raw}");
        }
    }

    // ── Enveloped ──────────────────────────────────────────────────────────

    #[test]
    fn enveloped_accepts_wrapped_and_bare() {
        let wrapped: Enveloped<LeaveOrgResult> = serde_json::from_str(
            r#"{"data":{"left":true,"org_uuid":"00000000-0000-0000-0000-000000000001"}}"#,
        )
        .unwrap();
        let bare: Enveloped<LeaveOrgResult> = serde_json::from_str(
            r#"{"left":true,"org_uuid":"00000000-0000-0000-0000-000000000001"}"#,
        )
        .unwrap();
        assert_eq!(wrapped.into_inner(), bare.into_inner());
    }

    /// `OrgLookupResult` is all-default, so it would accept `{"data": …}` as a
    /// bare value and come back empty if `Bare` were tried first.
    #[test]
    fn enveloped_prefers_wrapped_for_all_default_payloads() {
        let wrapped: Enveloped<OrgLookupResult> =
            serde_json::from_str(r#"{"data":{"list":["Acme"],"details":[]}}"#).unwrap();
        assert_eq!(wrapped.into_inner().list, vec!["Acme"]);
    }

    // ── Org administration request bodies ──────────────────────────────────

    #[test]
    fn update_org_member_request_omits_unset_fields() {
        let only_role = UpdateOrgMemberRequest {
            role: Some("admin".into()),
            active: None,
        };
        assert_eq!(
            serde_json::to_value(&only_role).unwrap(),
            serde_json::json!({ "role": "admin" })
        );
        let only_active = UpdateOrgMemberRequest {
            role: None,
            active: Some(false),
        };
        assert_eq!(
            serde_json::to_value(&only_active).unwrap(),
            serde_json::json!({ "active": false })
        );
    }

    #[test]
    fn transfer_ownership_request_sends_both_fields() {
        let new_owner = Uuid::from_u128(7);
        let default_role = TransferOwnershipRequest {
            new_owner_uuid: new_owner,
            previous_owner_role: None,
        };
        assert_eq!(
            serde_json::to_value(&default_role).unwrap(),
            serde_json::json!({ "new_owner_uuid": new_owner, "previous_owner_role": null })
        );
        let as_member = TransferOwnershipRequest {
            new_owner_uuid: new_owner,
            previous_owner_role: Some("member".into()),
        };
        assert_eq!(
            serde_json::to_value(&as_member).unwrap()["previous_owner_role"],
            "member"
        );
    }

    #[test]
    fn org_role_accepts_scopes_spelling() {
        let role: OrgRole = serde_json::from_str(
            r#"{"id":3,"name":"agent","scopes":["humchat:files:view_inline"]}"#,
        )
        .unwrap();
        assert_eq!(role.permissions, vec!["humchat:files:view_inline"]);
    }

    #[test]
    fn member_permissions_require_allow_and_deny() {
        // A response in an unexpected shape is an error, not "no overrides".
        assert!(serde_json::from_str::<MemberPermissions>(r#"{"overrides":{}}"#).is_err());
        let ok: MemberPermissions =
            serde_json::from_str(r#"{"allow":[],"deny":["humchat:files:download"]}"#).unwrap();
        assert_eq!(ok.deny, vec!["humchat:files:download"]);
    }
}

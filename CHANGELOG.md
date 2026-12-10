# Changelog

## Unreleased — Org administration parity

- **`verify_otp_with_org`** now posts `{email, otp, app_uuid, org_uuid}` to
  `/api/v1/auth/otp/verify`, which enforces org membership and resolves token
  policy from the real app. The `app_id` sentinel and fabricated
  `app_name`/`org_name` sent to `/api/app/auth/otp/verify` are gone. A
  non-blank `org_uuid` that is not a UUID is now refused client-side
  (`Error::Unexpected { status: 400 }`) without a request; it is never
  downgraded to an unscoped verify. `None`/blank is unchanged.
- **`TokenPair.org_access: Option<OrgAccessSummary>`** (additive,
  `#[serde(default)]`): inline `{role, permissions}` when the verify route
  returns it. A malformed value parses as `None` rather than failing sign-in.
- **`revoke_user_sessions`** (same signature) now calls
  `POST /api/admin/orgs/{org}/users/{user}/sessions/revoke-all` when both ids
  are UUIDs, then revokes only the supplied JTIs that call did not report.
  Non-UUID ids keep the old N × `revoke_jti` loop; a failed bulk call counts
  as one error and falls back to every JTI.
- New methods: `revoke_org_user_sessions`, `list_org_sessions`,
  `revoke_org_sessions`, `list_org_members`, `update_org_member`,
  `remove_org_member`, `transfer_ownership`, `leave_org`, `get_org_access`,
  `lookup_organizations`, `list_org_roles`, `create_org_role`,
  `update_org_role`, `delete_org_role`, `get_member_permissions`,
  `put_member_permissions`.
- New models: `AuthSession`, `SessionRevokeOutcome`, `OrgMember`,
  `UpdateOrgMemberRequest`, `TransferOwnershipRequest`,
  `TransferOwnershipResult`, `LeaveOrgResult`, `OrgAccess`,
  `OrgAccessSummary`, `OrgLookupResult`, `OrgLookupEntry`, `OrgRole`,
  `CreateOrgRoleRequest`, `UpdateOrgRoleRequest`,
  `MemberPermissionOverrides`, `MemberPermissions`. `TokenPair` is now also
  re-exported at the crate root.

## Unreleased — HumChat Connect bilateral org connections

- Models: `OrgConnectionStatus`, `ConnectHandshakePolicy`, `MonitorPrivacyCeiling`, `ExternalChatPolicy`, `OrgConnection`, `OrgConnectionList`, `OrgConnectPolicy`, `InviteOrgConnectionRequest`, `UpdateOrgConnectPolicyRequest`, `ConnectedMemberVerification`, `ConnectTargetResolution`.
- `ButtrBaseClient` methods (user bearer, `/api/v1/...`, top-level JSON): `invite_org_connection`, `accept_org_connection`, `revoke_org_connection`, `list_org_connections`, `get_org_connect_policy`, `update_org_connect_policy`, `verify_connected_member`, `resolve_connect_target`.
- API errors of the form `{"error":"<string>"}` (backend `AppError`) now surface as `Error::Api` instead of `Error::Unexpected`. Nested `{error:{message,code}}` and top-level `{message}` are unchanged.
- A negative `verify_connected_member` result and a `GuestFallback` target resolution omit org and user identity. These calls do not expose internal-only rooms.

## 0.8.1 — Admin session revoke methods

- **`revoke_jti(bearer, jti, ttl_seconds)`** → `POST /api/admin/sessions/revoke`
  (least-privilege, one JWT).
- **`org_revoke_all_sessions(bearer, org_uuid)`** → `POST /api/organizations/{org}/revoke-all-sessions`
  (nuclear; do **not** use for single-user deprovision).
- **`revoke_user_sessions(bearer, org, user, jtis, ttl)`** — least-privilege
  **N × `revoke_jti`** helper. ButtrBase has **no** admin bulk-per-user revoke
  route (verified against backend); org/user args are call-site documentation
  only until a bulk route lands.
- httpmock coverage for all three.

## 0.8.0 — HS256 introspection fallback

- Added transparent network-fallback to `/api/auth/introspect` for `HS256` tokens inside `ButtrBaseClient::verify_token`. Allows SDK verifiers to cleanly consume both `HS256` (max-speed login tokens) and `RS256` (drifting refreshed JWKS tokens) identically.
- Make sure to set `INTROSPECTION_API_KEY` in the environment if you plan on verifying `HS256` tokens.

## 0.7.0 — consumed by HumChat desktop client

Wired into `zlack_client_slint` (HumChat Slint desktop client). No public API changes; version bump signals first desktop-client consumer.

## 0.6.0 — 2026-06-25 — Claims data envelope (roles/email)

`Claims` gains optional `data: ClaimsData` (roles, email, org_uuid, user_uuid); `AuthContext` gains `roles: Vec<String>` and `email`. Additive — existing `sub`/`org`/`scope` consumers unaffected. Requires backend access tokens minted with the top-level-claims enrichment.

## 0.5.0 — 2026-06-20 — magic-link contract fix

### Changed (breaking)

- **`send_magic_link(email, app_uuid, redirect_to)`** now sends the fields the
  backend actually accepts (`email`, `app_uuid`, `redirect_to`) and returns
  `MagicLinkSent { sent, dev_token, expires_in_seconds }`. The previous
  signature sent `org_name`/`application` (ignored by the server) and omitted
  `app_uuid`/`redirect_to`, so cross-app federation could never work.
  - Pass an allowlisted `redirect_to` (origin registered on your app's
    `rp_origins` / redirect URL) so the email link returns to your callback and
    your app verifies the RS256 token. `None` ⇒ Buttrbase-hosted flow.
- **`magic_link_send`** is now a `#[deprecated]` alias delegating to
  `send_magic_link` with the corrected argument order.

### Added

- **`MagicLinkSent`** response model.

## 0.4.0 — 2026-06-20 — optional audience + pure-Rust crypto

### Changed (breaking)

- **`VerifierConfig.audience` is now `Option<String>`** (was `String`). buttrbase
  access tokens carry **no stable, per-application `aud` claim** — magic-link
  tokens set `aud` to the org *name* (or omit it) and client-credential tokens
  omit it entirely. Pinning a fixed audience therefore rejected legitimate
  tokens. When `audience` is `None` the verifier sets
  `validation.validate_aud = false`; identity then rests on the issuer + RS256
  signature + the `org`/`sub` claims. **Most consumers should pass `None`.**
  - Migration: `audience: "my-app".into()` → `audience: None` (or
    `audience: Some("my-app".into())` to keep enforcing a known audience).
- **`Verifier::audience()` now returns `Option<&str>`** (was `&str`).
- The bundled `ButtrBaseClient` verifier no longer hardcodes
  `audience: "buttrbase"` (which never matched a real token) — it uses `None`.

### Changed (build)

- JWT verification now uses `jsonwebtoken`'s **`rust_crypto`** (RustCrypto)
  backend instead of `aws_lc_rs`. This removes the `aws-lc-rs` C library and its
  `cmake`/C-toolchain build requirement; `reqwest`'s `rustls-tls` already pins
  the `ring` provider. RS256 verification behavior is unchanged.

## 0.3.0 — 2026-06-03 — org-aware registration + invitations

### Added

- **`finalize_registration(&FinalizeRegistrationRequest)`** — the new registration entry point. Replaces the legacy `register()` auto-create-by-domain behavior with an explicit `OrgChoice` (either `Create { name }` or `AcceptInvite { invitation_token }`). The full flow is now: `send_otp` → `verify_otp` → `finalize_registration`. See README "Compatibility & gotchas" for the migration recipe.
- **`OrgChoice<'a>`** — tagged enum surfacing the two registration paths.
- **`FinalizeRegistrationRequest<'a>`** — strongly-typed request body.
- **`check_org_name(name)`** → `CheckOrgNameResponse`. Replaces the prior `/api/auth/orgs/check` shim (which targeted a route the live Rust backend doesn't serve). Now hits `/api/auth/check-org-name`. Returns `{ available, reason, normalized }` where `reason ∈ { empty, too_short, too_long, invalid_chars, taken }`.
- **`create_invitation(org_uuid, &CreateInvitationRequest)`** → `CreateInvitationResponse` (includes the one-time-shown plaintext token + a ready-to-share `signup_url`).
- **`preview_invitation(token)`** → `InvitationPreview` (public, no auth — for "you're invited to Acme Inc" UI before signup).
- **`accept_invitation(token)`** → `AcceptInvitationResponse` (for already-logged-in users joining an additional org; brand-new users consume the invite via `finalize_registration` with `OrgChoice::AcceptInvite`).
- **`list_invitations(org_uuid)`** + **`revoke_invitation(org_uuid, invitation_id)`** for the admin management UI.

### Deprecated

- **`register(&RegisterRequest)`** — kept working against the live API (server-side `/api/auth/register` is unchanged for backward compat) but emits `#[deprecated]`. Migrate to `finalize_registration`. The legacy method always auto-created an org named after the email's domain — that broke the second sign-up from any domain and made invitations impossible.

### Migration recipe (0.2.x → 0.3.0)

```rust
// Before (0.2):
let token = client.send_otp(email, app_uuid).await?;
// (user enters code) — verify, then in one call:
client.register(&RegisterRequest {
    email,
    password: random_password.as_str(),
    org_name: "acme.com",           // auto-creates org with this name
    app_uuid,
    first_name: Some("Alice"),
    last_name: Some("Smith"),
}).await?;
```

```rust
// After (0.3): split into verify → finalize, with explicit org_choice.
client.send_otp(email, app_uuid).await?;
let v = client.verify_otp(email, code, app_uuid).await?;
client.finalize_registration(&FinalizeRegistrationRequest {
    email,
    password: random_password.as_str(),
    app_uuid,
    signup_token: &v.token,
    org_choice: OrgChoice::Create { name: "Acme Inc" },
    first_name: Some("Alice"),
    last_name: Some("Smith"),
}).await?;
```

Or, to accept an existing org's invitation:

```rust
org_choice: OrgChoice::AcceptInvite { invitation_token: "Bd9..." },
```

### Notes — progenitor experiment (investigated, deferred)

We evaluated [progenitor](https://docs.rs/progenitor) (Oxide's OpenAPI client generator) as a path to auto-generate the SDK from the [`buttrbase-openapi`](https://github.com/S7-Works/buttrbase-openapi) spec. Build pipeline + spec preprocessing were proved out, but progenitor 0.10 hit three hard friction points against the existing spec:

1. Required `operationId` on every operation (most legacy endpoints don't have one). **Workaround**: synthesized deterministic IDs from `method + path` in build.rs.
2. Refused unknown content types (`application/ocsp-request` was the trigger). **Workaround**: pre-filter the spec to skip endpoints by path pattern.
3. **Stopper**: internal assertion `response_types.len() <= 1` panicked on endpoints with multiple distinct success/error response schemas. No configuration knob.

Decision: defer the generator migration. Re-evaluate when either (a) progenitor catches up on multi-response support, or (b) we have time to normalize the spec to a stricter subset, or (c) we evaluate alternatives (oxide-progenitor-fork, openapi-generator-cli with rust-server template, or hand-rolling via openapi-typescript-codegen-style logic). Hand-written client remains the canonical surface for 0.3.x.

### Dependency changes

- No new runtime deps in 0.3.0. (The progenitor experiment used build-deps that have been removed.)

---

## 0.2.0 — 2026-06-02 — jsonwebtoken 9 → 10 + app_uuid migration

### Breaking (dependency)

- Bumped `jsonwebtoken` from `9.3` to `10.4.0` with `features = ["aws_lc_rs"]`. SDK public API is unchanged; this is a transitive dependency change. **If your app also depends on `jsonwebtoken` 10 directly (or via another transitive dep), you must enable exactly one of the `aws_lc_rs` / `rust_crypto` features on that dep — otherwise your app will SIGABRT on first JWT operation.** See README "Compatibility & gotchas" for the full explanation.
- This is NOT the same as `rustls`'s `CryptoProvider::install_default()` — jsonwebtoken 10 has its own internal crypto-provider abstraction selected by Cargo features at compile time.

### Why

`jsonwebtoken 10` introduced an internal `CryptoProvider` selected by feature flags at compile time. Without `aws_lc_rs` or `rust_crypto` enabled, every JWT operation panics. The SDK now pins `aws_lc_rs` so this Just Works for SDK consumers. ButtrBase backend hit this in production 2026-06-02 (~20-hour login outage); see `buttrbase-backend-rust/docs/CANONICAL_DEPS.md` for the canonical explanation.

---

## Unreleased — app_uuid migration

### Breaking
- `send_otp`, `verify_otp`, `magic_link_send`, `register` now take `app_uuid: Uuid` instead of `app: &str`. Slug-based app identifiers are no longer accepted by the backend.
  - `magic_link_send` previously did not carry an app identifier at all; it now requires `app_uuid` as its third argument.
  - `RegisterRequest` gains a required `app_uuid: Uuid` field.

### Added
- `exchange_api_key`, `exchange_refresh_token` — POST `/api/v1/auth/api-key/exchange`
- `oauth_start_url(provider, app_uuid, return_to)` helper
- App-level API key admin: `list_app_api_keys`, `create_app_api_key`, `revoke_app_api_key`, `rotate_app_api_key`
- OAuth config admin: `list_oauth_configs`, `create_oauth_config`, `update_oauth_config`, `delete_oauth_config`
- `read_audit_log` — per-app security audit log
- Model types: `ExchangeResponse`, `ApiKeySummary`, `CreatedKeyResponse`, `CreateApiKeyRequest`, `KeyType`, `ExpiryInput`, `OAuthConfigSummary`, `CreateOAuthConfigRequest`, `UpdateOAuthConfigRequest`, `AuditRow`, `AuditLogQuery`, `OAuthProvider`
- Crate dependency: `chrono` (default-features off; `serde` + `clock` features), used for typed timestamps on the new admin response types.

### Passkey support
- `passkey_register_begin`, `passkey_register_complete`,
  `passkey_authenticate_begin`, `passkey_authenticate_complete` — thin
  wrappers over `POST /api/passkeys/{register,authenticate}/{begin,complete}`.
  WebAuthn challenge / credential blobs are `serde_json::Value`
  (pass-through). `webauthn-rs` is deliberately *not* a dep on the SDK.
- `list_my_passkeys` — `GET /api/v1/me/passkeys`. Returns
  `Vec<PasskeyListItem>` in descending `created_at` order.
- `delete_my_passkey(credential_uuid)` — `DELETE /api/v1/me/passkeys/{uuid}`.
  Owner check enforced on the backend; other users' UUIDs return 404.
- Model types: `PasskeyRegistrationChallenge`,
  `PasskeyRegistrationComplete`, `PasskeyRegistrationResult`,
  `PasskeyAuthChallenge`, `PasskeyAuthComplete`, `PasskeyListItem`.
  Internal `DataEnvelope<T>` helper to unwrap the backend's
  `{data: ...}` shape for ergonomics.

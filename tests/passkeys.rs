#![forbid(unsafe_code)]

use buttrbase_sdk::{
    ButtrBaseClient, Error, FinanceStepUpBegin, FinanceStepUpComplete, PasskeyAuthComplete,
    PasskeyRegistrationComplete, UpdateAppRpConfig, UpdateAppRpConfigRequest,
};
use httpmock::prelude::*;
use httpmock::Method::{DELETE, PATCH};
use serde_json::json;
use uuid::Uuid;

fn make_client(server: &MockServer) -> ButtrBaseClient {
    ButtrBaseClient::with_base_url("bb_test_cid_pk", "bb_test_sk_pk", server.base_url())
}

// ── 1. POST /api/passkeys/register/begin ──────────────────────────────────

#[tokio::test]
async fn passkey_register_begin_with_explicit_app_uuid() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/register/begin")
            .header("Authorization", "Bearer user-tok-1")
            .json_body(json!({ "app_uuid": app_uuid }));
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": { "challenge": "Y2hhbGxlbmdl", "rp": { "id": "app.example.com", "name": "Buttrbase" } } },
                "registration_state": "reg_state_b64.hmac_sig"
            }
        }));
    });

    let client = make_client(&server);
    let res = client
        .passkey_register_begin("user-tok-1", Some(app_uuid))
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.registration_state, "reg_state_b64.hmac_sig");
    assert_eq!(res.challenge["publicKey"]["rp"]["id"], "app.example.com");
}

#[tokio::test]
async fn passkey_register_begin_falls_back_to_client_app_uuid() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/register/begin")
            .header("Authorization", "Bearer user-tok-2")
            .json_body(json!({ "app_uuid": app_uuid }));
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": { "challenge": "abc" } },
                "registration_state": "state_from_fallback"
            }
        }));
    });

    let client = make_client(&server).with_app_uuid(app_uuid);
    let res = client
        .passkey_register_begin("user-tok-2", None)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.registration_state, "state_from_fallback");
}

#[tokio::test]
async fn passkey_register_begin_sends_empty_object_when_app_uuid_unset() {
    let server = MockServer::start();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/register/begin")
            .header("Authorization", "Bearer user-tok-3")
            .json_body(json!({}));
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": {} },
                "registration_state": "state_unscoped"
            }
        }));
    });

    let client = make_client(&server);
    let res = client
        .passkey_register_begin("user-tok-3", None)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.registration_state, "state_unscoped");
}

// ── 2. POST /api/passkeys/register/complete ───────────────────────────────

#[tokio::test]
async fn passkey_register_complete_with_app_uuid_and_nickname() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
    let cred_uuid = Uuid::parse_str("99999999-8888-7777-6666-555555555555").unwrap();
    let credential = json!({
        "id": "cred_id_b64",
        "rawId": "cred_id_b64",
        "type": "public-key",
        "response": { "clientDataJSON": "eyJ0eXBlIjoiY3JlYXRlIn0", "attestationObject": "o2NmbXRkbm9uZQ" }
    });

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/register/complete")
            .header("Authorization", "Bearer user-tok-reg")
            .json_body(json!({
                "registration_state": "reg_state_1",
                "credential": credential,
                "app_uuid": app_uuid,
                "nickname": "MacBook Touch ID"
            }));
        then.status(200).json_body(json!({
            "data": {
                "credential_id": "cred_id_b64",
                "credential_uuid": cred_uuid,
                "nickname": "MacBook Touch ID",
                "message": "Passkey registered successfully"
            }
        }));
    });

    let client = make_client(&server);
    let req = PasskeyRegistrationComplete::new("reg_state_1", credential)
        .with_app_uuid(app_uuid)
        .with_nickname("MacBook Touch ID");
    let res = client
        .passkey_register_complete("user-tok-reg", &req)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.credential_id, "cred_id_b64");
    assert_eq!(res.credential_uuid, Some(cred_uuid));
    assert_eq!(res.nickname.as_deref(), Some("MacBook Touch ID"));
    assert_eq!(res.message, "Passkey registered successfully");
}

#[tokio::test]
async fn passkey_register_complete_omits_optional_fields_and_parses_minimal_response() {
    let server = MockServer::start();
    let credential = json!({ "id": "cred_minimal", "type": "public-key" });

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/register/complete")
            .header("Authorization", "Bearer user-tok-min")
            .json_body(json!({
                "registration_state": "reg_state_min",
                "credential": credential
            }));
        then.status(200).json_body(json!({
            "data": {
                "credential_id": "cred_minimal",
                "message": "Passkey registered successfully"
            }
        }));
    });

    let client = make_client(&server);
    let req = PasskeyRegistrationComplete::new("reg_state_min", credential);
    let res = client
        .passkey_register_complete("user-tok-min", &req)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.credential_id, "cred_minimal");
    assert_eq!(res.credential_uuid, None);
    assert_eq!(res.nickname, None);
}

// ── 3. POST /api/auth/passkey-signup/challenge ────────────────────────────

#[tokio::test]
async fn passkey_signup_challenge_posts_email_and_app_uuid() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("22222222-3333-4444-5555-666666666666").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/auth/passkey-signup/challenge")
            .header_exists("Authorization")
            .json_body(json!({
                "email": "newuser@example.com",
                "app_uuid": app_uuid
            }));
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": { "challenge": "c2lnbnVw" } },
                "signup_token": "eyJ.signup.jwt",
                "registration_state": "signup_reg_state_b64"
            }
        }));
    });

    let client = make_client(&server);
    let res = client
        .passkey_signup_challenge("newuser@example.com", app_uuid)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.signup_token, "eyJ.signup.jwt");
    assert_eq!(res.registration_state, "signup_reg_state_b64");
    assert_eq!(res.challenge["publicKey"]["challenge"], "c2lnbnVw");
}

// ── 4. POST /api/passkeys/authenticate/begin ──────────────────────────────

#[tokio::test]
async fn passkey_auth_begin_passes_app_uuid_and_email_query_params() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("33333333-4444-5555-6666-777777777777").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/authenticate/begin")
            .query_param("app_uuid", app_uuid.to_string())
            .query_param("email", "alice+work@example.com");
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": { "challenge": "YXV0aA", "rpId": "app.example.com" } },
                "auth_state": "auth_state_signed.sig"
            }
        }));
    });

    let client = make_client(&server);
    let res = client
        .passkey_auth_begin(Some("alice+work@example.com"), Some(app_uuid))
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.auth_state, "auth_state_signed.sig");
    assert_eq!(res.challenge["publicKey"]["rpId"], "app.example.com");
}

#[tokio::test]
async fn passkey_auth_begin_falls_back_to_client_app_uuid_and_omits_none_email() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("44444444-5555-6666-7777-888888888888").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/authenticate/begin")
            .query_param("app_uuid", app_uuid.to_string())
            .matches(|req| {
                req.query_params
                    .as_ref()
                    .map(|qp| qp.len() == 1 && qp[0].0 == "app_uuid")
                    .unwrap_or(false)
            });
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": { "challenge": "ZGlzY292ZXJhYmxl" } },
                "auth_state": "auth_state_app_only"
            }
        }));
    });

    let client = make_client(&server).with_app_uuid(app_uuid);
    let res = client.passkey_auth_begin(None, None).await.unwrap();

    mock.assert();
    assert_eq!(res.auth_state, "auth_state_app_only");
}

#[tokio::test]
async fn passkey_auth_begin_omits_all_query_params_when_none() {
    let server = MockServer::start();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/authenticate/begin")
            .matches(|req| req.query_params.as_ref().map(|qp| qp.is_empty()).unwrap_or(true));
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": {} },
                "auth_state": "auth_state_empty_qs"
            }
        }));
    });

    let client = make_client(&server);
    let res = client.passkey_auth_begin(None, None).await.unwrap();

    mock.assert();
    assert_eq!(res.auth_state, "auth_state_empty_qs");
}

// ── 5. POST /api/passkeys/authenticate/complete ───────────────────────────

#[tokio::test]
async fn passkey_auth_complete_deserializes_direct_auth_result() {
    let server = MockServer::start();
    let user_uuid = Uuid::parse_str("aaaaaaaa-1111-2222-3333-444444444444").unwrap();
    let session_id = Uuid::parse_str("bbbbbbbb-1111-2222-3333-444444444444").unwrap();
    let credential = json!({
        "id": "cred_1",
        "rawId": "cred_1",
        "type": "public-key",
        "response": { "clientDataJSON": "e30", "authenticatorData": "AAAA", "signature": "BBBB" }
    });

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/passkeys/authenticate/complete")
            .json_body(json!({
                "auth_state": "auth_state_1",
                "credential": credential
            }));
        then.status(200).json_body(json!({
            "access_token": "eyJ.access.rs256",
            "refresh_token": "eyJ.refresh.tok",
            "token_type": "Bearer",
            "expires_in": 900,
            "user_uuid": user_uuid,
            "session_id": session_id
        }));
    });

    let client = make_client(&server);
    let res = client
        .passkey_auth_complete(&PasskeyAuthComplete {
            auth_state: "auth_state_1".to_string(),
            credential,
        })
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.access_token, "eyJ.access.rs256");
    assert_eq!(res.refresh_token, "eyJ.refresh.tok");
    assert_eq!(res.token_type, "Bearer");
    assert_eq!(res.expires_in, 900);
    assert_eq!(res.user_uuid, user_uuid);
    assert_eq!(res.session_id, Some(session_id));
}

#[tokio::test]
async fn passkey_auth_complete_accepts_omitted_session_id() {
    let server = MockServer::start();
    let user_uuid = Uuid::parse_str("cccccccc-1111-2222-3333-444444444444").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST).path("/api/passkeys/authenticate/complete");
        then.status(200).json_body(json!({
            "access_token": "eyJ.access.no_sess",
            "refresh_token": "eyJ.refresh.no_sess",
            "token_type": "Bearer",
            "expires_in": 420,
            "user_uuid": user_uuid
        }));
    });

    let client = make_client(&server);
    let res = client
        .passkey_auth_complete(&PasskeyAuthComplete {
            auth_state: "auth_state_2".to_string(),
            credential: json!({ "id": "cred_2" }),
        })
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.access_token, "eyJ.access.no_sess");
    assert_eq!(res.user_uuid, user_uuid);
    assert_eq!(res.session_id, None);
}

// ── 6. GET /api/v1/me/passkeys ────────────────────────────────────────────

#[tokio::test]
async fn list_my_passkeys_returns_direct_json_array() {
    let server = MockServer::start();
    let cred_uuid = Uuid::parse_str("55555555-6666-7777-8888-999999999999").unwrap();
    let app_uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();

    let mock = server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/me/passkeys")
            .header("Authorization", "Bearer user-tok-list");
        then.status(200).json_body(json!([
            {
                "credential_uuid": cred_uuid,
                "credential_id_prefix": "abcdefghijkl",
                "app_uuid": app_uuid,
                "nickname": "iPhone Face ID",
                "last_used_at": "2026-12-01T12:00:00Z",
                "created_at": "2026-11-01T08:30:00Z"
            }
        ]));
    });

    let client = make_client(&server);
    let items = client.list_my_passkeys("user-tok-list").await.unwrap();

    mock.assert();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].credential_uuid, cred_uuid);
    assert_eq!(items[0].credential_id_prefix, "abcdefghijkl");
    assert_eq!(items[0].app_uuid, Some(app_uuid));
    assert_eq!(items[0].nickname.as_deref(), Some("iPhone Face ID"));
    assert!(items[0].last_used_at.is_some());
}

// ── 7. PATCH /api/v1/me/passkeys/{credential_uuid} ────────────────────────

#[tokio::test]
async fn rename_my_passkey_patches_nickname_and_returns_item() {
    let server = MockServer::start();
    let cred_uuid = Uuid::parse_str("66666666-7777-8888-9999-aaaaaaaaaaaa").unwrap();

    let mock = server.mock(|when, then| {
        when.method(PATCH)
            .path(format!("/api/v1/me/passkeys/{}", cred_uuid))
            .header("Authorization", "Bearer user-tok-rename")
            .json_body(json!({ "nickname": "Work YubiKey 5C" }));
        then.status(200).json_body(json!({
            "credential_uuid": cred_uuid,
            "credential_id_prefix": "yubikey12345",
            "app_uuid": null,
            "nickname": "Work YubiKey 5C",
            "last_used_at": null,
            "created_at": "2026-11-15T10:00:00Z"
        }));
    });

    let client = make_client(&server);
    let item = client
        .rename_my_passkey("user-tok-rename", cred_uuid, "Work YubiKey 5C")
        .await
        .unwrap();

    mock.assert();
    assert_eq!(item.credential_uuid, cred_uuid);
    assert_eq!(item.nickname.as_deref(), Some("Work YubiKey 5C"));
}

// ── 8. DELETE /api/v1/me/passkeys/{credential_uuid} ───────────────────────

#[tokio::test]
async fn delete_my_passkey_sends_delete_with_bearer() {
    let server = MockServer::start();
    let cred_uuid = Uuid::parse_str("77777777-8888-9999-aaaa-bbbbbbbbbbbb").unwrap();

    let mock = server.mock(|when, then| {
        when.method(DELETE)
            .path(format!("/api/v1/me/passkeys/{}", cred_uuid))
            .header("Authorization", "Bearer user-tok-del");
        then.status(200).json_body(json!({ "status": "deleted" }));
    });

    let client = make_client(&server);
    client
        .delete_my_passkey("user-tok-del", cred_uuid)
        .await
        .unwrap();

    mock.assert();
}

// ── 9. GET /api/v1/apps/{app_uuid}/rp-config ──────────────────────────────

#[tokio::test]
async fn get_app_rp_config_returns_direct_rp_config() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("88888888-9999-aaaa-bbbb-cccccccccccc").unwrap();

    let mock = server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/v1/apps/{}/rp-config", app_uuid))
            .header("Authorization", "Bearer admin-tok-get");
        then.status(200).json_body(json!({
            "app_uuid": app_uuid,
            "rp_id": "app.example.com",
            "rp_origins": [
                "https://app.example.com",
                "http://localhost:3001"
            ]
        }));
    });

    let client = make_client(&server);
    let cfg = client
        .get_app_rp_config("admin-tok-get", app_uuid)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(cfg.app_uuid, app_uuid);
    assert_eq!(cfg.rp_id.as_deref(), Some("app.example.com"));
    assert_eq!(
        cfg.rp_origins,
        vec![
            "https://app.example.com".to_string(),
            "http://localhost:3001".to_string()
        ]
    );
}

// ── 10. PATCH /api/v1/apps/{app_uuid}/rp-config ───────────────────────────

#[tokio::test]
async fn update_app_rp_config_patches_and_returns_updated_config() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("88888888-9999-aaaa-bbbb-dddddddddddd").unwrap();

    let mock = server.mock(|when, then| {
        when.method(PATCH)
            .path(format!("/api/v1/apps/{}/rp-config", app_uuid))
            .header("Authorization", "Bearer admin-tok-patch")
            .json_body(json!({
                "rp_id": "joinworkahub.com",
                "rp_origins": ["https://app.joinworkahub.com"]
            }));
        then.status(200).json_body(json!({
            "app_uuid": app_uuid,
            "rp_id": "joinworkahub.com",
            "rp_origins": ["https://app.joinworkahub.com"]
        }));
    });

    let client = make_client(&server);
    let req = UpdateAppRpConfig {
        rp_id: Some("joinworkahub.com".to_string()),
        rp_origins: Some(vec!["https://app.joinworkahub.com".to_string()]),
    };
    let cfg = client
        .update_app_rp_config("admin-tok-patch", app_uuid, &req)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(cfg.app_uuid, app_uuid);
    assert_eq!(cfg.rp_id.as_deref(), Some("joinworkahub.com"));
    assert_eq!(cfg.rp_origins, vec!["https://app.joinworkahub.com"]);
}

#[tokio::test]
async fn update_app_rp_config_partial_patch_omits_none_and_supports_legacy_alias() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("88888888-9999-aaaa-bbbb-eeeeeeeeeeee").unwrap();

    let mock = server.mock(|when, then| {
        when.method(PATCH)
            .path(format!("/api/v1/apps/{}/rp-config", app_uuid))
            .header("Authorization", "Bearer admin-tok-partial")
            .json_body(json!({
                "rp_origins": ["https://staging.example.com"]
            }));
        then.status(200).json_body(json!({
            "app_uuid": app_uuid,
            "rp_id": null,
            "rp_origins": ["https://staging.example.com"]
        }));
    });

    let client = make_client(&server);
    let req = UpdateAppRpConfigRequest {
        rp_id: None,
        rp_origins: Some(vec!["https://staging.example.com".to_string()]),
    };
    let cfg = client
        .update_app_rp_config("admin-tok-partial", app_uuid, &req)
        .await
        .unwrap();

    mock.assert();
    assert_eq!(cfg.rp_id, None);
    assert_eq!(cfg.rp_origins, vec!["https://staging.example.com"]);
}

// ── 11. POST /api/v1/finance/step-up/begin ────────────────────────────────

#[tokio::test]
async fn finance_step_up_begin_posts_context_and_unwraps_challenge() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("99999999-aaaa-bbbb-cccc-dddddddddddd").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/finance/step-up/begin")
            .header("Authorization", "Bearer finance-tok-1")
            .json_body(json!({
                "disbursement_id": "disb_2026_001",
                "amount_minor": 250000,
                "app_uuid": app_uuid
            }));
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": { "challenge": "ZmluYW5jZQ", "userVerification": "required" } },
                "step_up_state": "step_up_state_signed.hmac",
                "expires_in": 300,
                "disbursement_id": "disb_2026_001",
                "amount_minor": 250000
            }
        }));
    });

    let client = make_client(&server);
    let res = client
        .finance_step_up_begin(
            "finance-tok-1",
            &FinanceStepUpBegin {
                disbursement_id: Some("disb_2026_001".to_string()),
                amount_minor: Some(250_000),
                app_uuid: Some(app_uuid),
            },
        )
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.step_up_state, "step_up_state_signed.hmac");
    assert_eq!(res.challenge["publicKey"]["userVerification"], "required");
    assert_eq!(res.expires_in, Some(300));
    assert_eq!(res.disbursement_id.as_deref(), Some("disb_2026_001"));
    assert_eq!(res.amount_minor, Some(250_000));
}

#[tokio::test]
async fn finance_step_up_begin_falls_back_to_client_app_uuid() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("99999999-aaaa-bbbb-cccc-eeeeeeeeeeee").unwrap();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/finance/step-up/begin")
            .header("Authorization", "Bearer finance-tok-2")
            .json_body(json!({
                "disbursement_id": "disb_2026_002",
                "app_uuid": app_uuid
            }));
        then.status(200).json_body(json!({
            "data": {
                "challenge": { "publicKey": { "challenge": "c3RlcHVw" } },
                "step_up_state": "step_up_state_fallback"
            }
        }));
    });

    let client = make_client(&server).with_app_uuid(app_uuid);
    let res = client
        .finance_step_up_begin(
            "finance-tok-2",
            &FinanceStepUpBegin {
                disbursement_id: Some("disb_2026_002".to_string()),
                amount_minor: None,
                app_uuid: None,
            },
        )
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.step_up_state, "step_up_state_fallback");
}

// ── 12. POST /api/v1/finance/step-up/complete ─────────────────────────────

#[tokio::test]
async fn finance_step_up_complete_unwraps_access_token_and_expiry() {
    let server = MockServer::start();
    let cred_uuid = Uuid::parse_str("12345678-1234-1234-1234-1234567890ab").unwrap();
    let credential = json!({
        "id": "cred_fin_1",
        "rawId": "cred_fin_1",
        "type": "public-key",
        "response": { "clientDataJSON": "e30", "authenticatorData": "AAAA", "signature": "CCCC" }
    });

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/finance/step-up/complete")
            .header("Authorization", "Bearer finance-tok-complete")
            .json_body(json!({
                "step_up_state": "step_up_state_signed.hmac",
                "credential": credential
            }));
        then.status(200).json_body(json!({
            "data": {
                "access_token": "eyJ.stepup.jwt",
                "step_up_expires_at": 1796162400,
                "expires_in": 300,
                "step_up_factor": "passkey",
                "verified": true,
                "disbursement_id": "disb_2026_001",
                "amount_minor": 250000,
                "credential_uuid": cred_uuid
            }
        }));
    });

    let client = make_client(&server);
    let res = client
        .finance_step_up_complete(
            "finance-tok-complete",
            &FinanceStepUpComplete {
                step_up_state: "step_up_state_signed.hmac".to_string(),
                credential,
            },
        )
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.access_token, "eyJ.stepup.jwt");
    assert_eq!(res.step_up_token.as_deref(), Some("eyJ.stepup.jwt"));
    assert_eq!(res.step_up_expires_at, Some(1_796_162_400));
    assert_eq!(res.expires_in, Some(300));
    assert_eq!(res.step_up_factor.as_deref(), Some("passkey"));
    assert!(res.verified);
    assert_eq!(res.disbursement_id.as_deref(), Some("disb_2026_001"));
    assert_eq!(res.amount_minor, Some(250_000));
    assert_eq!(res.credential_uuid, Some(cred_uuid));
}

#[tokio::test]
async fn finance_step_up_complete_accepts_step_up_token_and_rfc3339_expiry() {
    let server = MockServer::start();

    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/finance/step-up/complete")
            .header("Authorization", "Bearer finance-tok-alt");
        then.status(200).json_body(json!({
            "data": {
                "step_up_token": "eyJ.stepup.alt",
                "expires_at": "2026-12-01T22:00:00Z",
                "factor": "webauthn"
            }
        }));
    });

    let client = make_client(&server);
    let res = client
        .finance_step_up_complete(
            "finance-tok-alt",
            &FinanceStepUpComplete {
                step_up_state: "state_alt".to_string(),
                credential: json!({ "id": "cred_alt" }),
            },
        )
        .await
        .unwrap();

    mock.assert();
    assert_eq!(res.access_token, "eyJ.stepup.alt");
    assert_eq!(res.step_up_token.as_deref(), Some("eyJ.stepup.alt"));
    assert_eq!(res.step_up_expires_at, Some(1_796_162_400));
    assert_eq!(res.step_up_factor.as_deref(), Some("webauthn"));
    assert!(res.verified);
}

// ── Error propagation: 401, 404, 400 ──────────────────────────────────────

#[tokio::test]
async fn error_propagation_401_unauthorized() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(GET).path("/api/v1/me/passkeys");
        then.status(401).json_body(json!({
            "error": { "message": "Authentication required", "code": "UNAUTHORIZED" }
        }));
    });

    let client = make_client(&server);
    let err = client.list_my_passkeys("expired-tok").await.unwrap_err();
    mock.assert();

    match err {
        Error::Api {
            status,
            message,
            code,
        } => {
            assert_eq!(status, 401);
            assert_eq!(message, "Authentication required");
            assert_eq!(code.as_deref(), Some("UNAUTHORIZED"));
        }
        other => panic!("expected Error::Api 401, got {other:?}"),
    }
}

#[tokio::test]
async fn error_propagation_404_not_found() {
    let server = MockServer::start();
    let cred_uuid = Uuid::nil();
    let app_uuid = Uuid::nil();

    let del_mock = server.mock(|when, then| {
        when.method(DELETE)
            .path(format!("/api/v1/me/passkeys/{}", cred_uuid));
        then.status(404)
            .json_body(json!({ "message": "passkey not found" }));
    });
    let rp_mock = server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/v1/apps/{}/rp-config", app_uuid));
        then.status(404)
            .json_body(json!({ "message": "application not found" }));
    });

    let client = make_client(&server);
    match client.delete_my_passkey("tok", cred_uuid).await.unwrap_err() {
        Error::Api {
            status, message, ..
        } => {
            assert_eq!(status, 404);
            assert_eq!(message, "passkey not found");
        }
        other => panic!("expected Error::Api 404, got {other:?}"),
    }
    match client.get_app_rp_config("tok", app_uuid).await.unwrap_err() {
        Error::Api {
            status, message, ..
        } => {
            assert_eq!(status, 404);
            assert_eq!(message, "application not found");
        }
        other => panic!("expected Error::Api 404, got {other:?}"),
    }

    del_mock.assert();
    rp_mock.assert();
}

#[tokio::test]
async fn error_propagation_400_bad_request() {
    let server = MockServer::start();
    let app_uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();

    let rp_mock = server.mock(|when, then| {
        when.method(PATCH)
            .path(format!("/api/v1/apps/{}/rp-config", app_uuid));
        then.status(400).json_body(json!({
            "error": { "message": "rp_id must be a bare hostname", "code": "INVALID_RP_ID" }
        }));
    });
    let step_up_mock = server.mock(|when, then| {
        when.method(POST).path("/api/v1/finance/step-up/complete");
        then.status(400)
            .json_body(json!({ "message": "Invalid step-up state" }));
    });

    let client = make_client(&server);
    match client
        .update_app_rp_config(
            "admin-tok",
            app_uuid,
            &UpdateAppRpConfig {
                rp_id: Some("https://bad.example.com".to_string()),
                rp_origins: None,
            },
        )
        .await
        .unwrap_err()
    {
        Error::Api {
            status,
            message,
            code,
        } => {
            assert_eq!(status, 400);
            assert_eq!(message, "rp_id must be a bare hostname");
            assert_eq!(code.as_deref(), Some("INVALID_RP_ID"));
        }
        other => panic!("expected Error::Api 400, got {other:?}"),
    }

    match client
        .finance_step_up_complete(
            "user-tok",
            &FinanceStepUpComplete {
                step_up_state: "corrupt".to_string(),
                credential: json!({}),
            },
        )
        .await
        .unwrap_err()
    {
        Error::Api {
            status, message, ..
        } => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid step-up state");
        }
        other => panic!("expected Error::Api 400, got {other:?}"),
    }

    rp_mock.assert();
    step_up_mock.assert();
}

#![forbid(unsafe_code)]

//! Backward-compatibility guard for the HumChat server (`zlack_server`).
//!
//! Each call below copies the argument types of a real `zlack_server` call
//! site (`src/auth_otp.rs`), so a signature change that would break that
//! crate fails to compile here first. The runtime test drives the brokered
//! OTP sign-in exactly as `auth_otp::otp_verify` does.

use buttrbase_sdk::models::{FinalizeRegistrationRequest, OrgChoice};
use buttrbase_sdk::{ButtrBaseClient, Error as ButtrBaseError};
use httpmock::prelude::*;
use serde_json::json;
use uuid::Uuid;

/// `auth_otp.rs` status mapping: an exhaustive match over every variant.
fn upstream_status(error: &ButtrBaseError) -> u16 {
    match error {
        ButtrBaseError::Api { status, .. } | ButtrBaseError::Unexpected { status, .. } => *status,
        ButtrBaseError::Network(_) | ButtrBaseError::Verify(_) | ButtrBaseError::Json(_) => 0,
    }
}

/// Call shapes from `auth_otp.rs`. Compiled, not run.
#[allow(dead_code)]
async fn zlack_call_shapes(
    client_id: String,
    client_secret: String,
    email: String,
    otp: String,
    org_uuid: String,
    refresh: &str,
) -> Result<(), ButtrBaseError> {
    let bb = ButtrBaseClient::new(client_id, client_secret);
    let app_uuid = Uuid::nil();

    bb.send_otp(&email, app_uuid).await?;

    let pair = bb
        .verify_otp_with_org(&email, &otp, app_uuid, Some(&org_uuid))
        .await?;
    let _token: String = pair.token;
    let _refresh: Option<String> = pair.refresh_token;
    let _user: Option<String> = pair.user_uuid.map(|u| u.to_string());

    let pair = bb.verify_otp(&email, otp.trim(), app_uuid).await?;
    let password = Uuid::new_v4().to_string();
    let name = String::from("Acme");
    let first_name = String::from("Ada");
    let last_name: Option<String> = None;
    let request = FinalizeRegistrationRequest {
        email: &email,
        password: &password,
        app_uuid,
        signup_token: &pair.token,
        org_choice: OrgChoice::Create { name: &name },
        first_name: Some(first_name.as_str()),
        last_name: last_name.as_deref(),
    };
    let result = bb.finalize_registration(&request).await?;
    let _: (String, String, String) = (result.access_token, result.refresh_token, result.user_uuid);

    let _ = bb.refresh_token(refresh).await?;
    Ok(())
}

#[tokio::test]
async fn brokered_otp_verify_with_org_matches_zlack_flow() {
    let server = MockServer::start();
    let app_uuid = Uuid::from_u128(0xA11);
    let org_uuid = Uuid::from_u128(0x0A).to_string();
    let v1 = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/auth/otp/verify")
            .json_body(json!({
                "email": "ada@example.com",
                "otp": "123456",
                "app_uuid": app_uuid,
                "org_uuid": org_uuid,
            }));
        then.status(200).json_body(json!({
            "token": "access_jwt",
            "refresh_token": "refresh_jwt",
            "user_uuid": "00000000-0000-0000-0000-000000000002"
        }));
    });
    let base = server.base_url();
    let bb = ButtrBaseClient::with_base_url("client-id", "client-secret", &base);

    let pair = bb
        .verify_otp_with_org("ada@example.com", "123456", app_uuid, Some(&org_uuid))
        .await
        .unwrap();
    v1.assert();
    assert_eq!(pair.token, "access_jwt");
    assert_eq!(pair.refresh_token.as_deref(), Some("refresh_jwt"));
    assert_eq!(
        pair.user_uuid.map(|u| u.to_string()).as_deref(),
        Some("00000000-0000-0000-0000-000000000002")
    );
}

#[tokio::test]
async fn wrong_otp_still_maps_to_an_upstream_status() {
    // The v1 route answers a wrong code with 400; zlack maps every verify
    // error to its own 401, so only the presence of a status matters.
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST).path("/api/v1/auth/otp/verify");
        then.status(400)
            .json_body(json!({ "error": "Incorrect OTP" }));
    });
    let bb = ButtrBaseClient::with_base_url("client-id", "client-secret", server.base_url());
    let org_uuid = Uuid::from_u128(0x0A).to_string();
    let err = bb
        .verify_otp_with_org("ada@example.com", "000000", Uuid::nil(), Some(&org_uuid))
        .await
        .unwrap_err();
    assert_eq!(upstream_status(&err), 400);
}

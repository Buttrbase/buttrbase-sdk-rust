#![forbid(unsafe_code)]

//! HTTP mocks for HumChat Connect bilateral org connections.
//!
//! Paths are the shipped `/api/v1/...` routes. Error bodies use the backend
//! `{"error":"<string>"}` shape, which the client maps to [`Error::Api`].

use buttrbase_sdk::{
    ButtrBaseClient, ConnectHandshakePolicy, ConnectTargetResolution, ConnectedMemberVerification,
    Error, ExternalChatPolicy, InviteOrgConnectionRequest, MonitorPrivacyCeiling,
    OrgConnectionStatus, UpdateOrgConnectPolicyRequest,
};
use httpmock::prelude::*;
use httpmock::Method::PUT;
use serde_json::{json, Value};
use uuid::Uuid;

fn make_client(server: &MockServer) -> ButtrBaseClient {
    ButtrBaseClient::with_base_url(
        "bb_test_cid_connect",
        "bb_test_sk_connect",
        server.base_url(),
    )
}

fn org(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn connection_json(status: &str) -> Value {
    json!({
        "connection_id": org(1),
        "initiator_org_uuid": org(10),
        "target_org_uuid": org(20),
        "target_domain": "partner.example",
        "status": status,
        "handshake_policy": "admins_only",
        "default_external_chat_policy": "session_only",
        "dlp_watermarked": true,
        "relay_memory_isolated": true,
        "invited_by_user_uuid": org(30),
        "created_at": "2026-12-09T12:00:00Z",
        "updated_at": "2026-12-09T12:00:00Z"
    })
}

fn assert_api(err: Error, status: u16, message: &str) {
    match err {
        Error::Api {
            status: got,
            message: msg,
            code,
        } => {
            assert_eq!(got, status);
            assert_eq!(msg, message);
            assert!(code.is_none());
        }
        other => panic!("expected Error::Api, got {other:?}"),
    }
}

#[tokio::test]
async fn invite_by_domain_posts_bearer_and_omits_org_uuid() {
    let server = MockServer::start();
    let initiator = org(10);
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v1/orgs/{initiator}/connections/invite"))
            .header("Authorization", "Bearer admin-tok")
            .json_body(json!({"target_domain": "partner.example"}));
        then.status(200).json_body(connection_json("pending"));
    });

    let client = make_client(&server);
    let link = client
        .invite_org_connection(
            "admin-tok",
            initiator,
            &InviteOrgConnectionRequest::for_domain("partner.example"),
        )
        .await
        .unwrap();

    mock.assert();
    assert_eq!(link.status, OrgConnectionStatus::Pending);
    assert_eq!(link.target_domain, "partner.example");
    assert!(link.accepted_by_user_uuid.is_none());
    assert!(link.dlp_watermarked);
    assert!(link.relay_memory_isolated);
}

#[tokio::test]
async fn invite_forbidden_is_api_403() {
    let server = MockServer::start();
    let initiator = org(10);
    server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v1/orgs/{initiator}/connections/invite"))
            .header("Authorization", "Bearer member-tok");
        then.status(403).json_body(json!({
            "error": "Caller cannot invite, or humchat.connect_orgs is not enabled"
        }));
    });

    let err = make_client(&server)
        .invite_org_connection(
            "member-tok",
            initiator,
            &InviteOrgConnectionRequest::for_org(org(20)),
        )
        .await
        .unwrap_err();
    assert_api(
        err,
        403,
        "Caller cannot invite, or humchat.connect_orgs is not enabled",
    );
}

#[tokio::test]
async fn accept_activates_pending_link() {
    let server = MockServer::start();
    let target = org(20);
    let connection_id = org(1);
    let ok = server.mock(|when, then| {
        when.method(POST)
            .path(format!(
                "/api/v1/orgs/{target}/connections/{connection_id}/accept"
            ))
            .header("Authorization", "Bearer target-admin");
        then.status(200).json_body(json!({
            "connection_id": connection_id,
            "initiator_org_uuid": org(10),
            "target_org_uuid": target,
            "target_domain": "partner.example",
            "status": "active",
            "handshake_policy": "member_request",
            "default_external_chat_policy": "connect_persistent",
            "dlp_watermarked": true,
            "relay_memory_isolated": true,
            "invited_by_user_uuid": org(30),
            "accepted_by_user_uuid": org(40),
            "created_at": "2026-12-09T12:00:00Z",
            "updated_at": "2026-12-09T12:05:00Z"
        }));
    });

    let link = make_client(&server)
        .accept_org_connection("target-admin", target, connection_id)
        .await
        .unwrap();
    ok.assert();
    assert_eq!(link.status, OrgConnectionStatus::Active);
    assert_eq!(link.accepted_by_user_uuid, Some(org(40)));
    assert_eq!(link.handshake_policy, ConnectHandshakePolicy::MemberRequest);
    assert_eq!(
        link.default_external_chat_policy,
        ExternalChatPolicy::ConnectPersistent
    );
}

#[tokio::test]
async fn accept_conflict_is_409() {
    let server = MockServer::start();
    let target = org(20);
    let connection_id = org(1);
    server.mock(|when, then| {
        when.method(POST)
            .path(format!(
                "/api/v1/orgs/{target}/connections/{connection_id}/accept"
            ))
            .header("Authorization", "Bearer target-admin");
        then.status(409)
            .json_body(json!({"error": "connection is already active"}));
    });
    let err = make_client(&server)
        .accept_org_connection("target-admin", target, connection_id)
        .await
        .unwrap_err();
    assert_api(err, 409, "connection is already active");
}

#[tokio::test]
async fn revoke_missing_link_is_404_and_success_marks_revoked() {
    let server = MockServer::start();
    let host = org(10);
    let connection_id = org(1);
    let path = format!("/api/v1/orgs/{host}/connections/{connection_id}/revoke");

    server.mock(|when, then| {
        when.method(POST)
            .path(path.clone())
            .header("Authorization", "Bearer admin");
        then.status(404)
            .json_body(json!({"error": "connection not found"}));
    });
    let err = make_client(&server)
        .revoke_org_connection("admin", host, connection_id)
        .await
        .unwrap_err();
    assert_api(err, 404, "connection not found");

    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST)
            .path(format!(
                "/api/v1/orgs/{host}/connections/{connection_id}/revoke"
            ))
            .header("Authorization", "Bearer admin");
        then.status(200).json_body(json!({
            "connection_id": connection_id,
            "initiator_org_uuid": host,
            "target_org_uuid": org(20),
            "target_domain": "partner.example",
            "status": "revoked",
            "handshake_policy": "admins_only",
            "default_external_chat_policy": "session_only",
            "dlp_watermarked": true,
            "relay_memory_isolated": true,
            "invited_by_user_uuid": org(30),
            "revoked_by_user_uuid": org(30),
            "created_at": "2026-12-09T12:00:00Z",
            "updated_at": "2026-12-09T13:00:00Z",
            "revoked_at": "2026-12-09T13:00:00Z"
        }));
    });
    let link = make_client(&server)
        .revoke_org_connection("admin", host, connection_id)
        .await
        .unwrap();
    assert_eq!(link.status, OrgConnectionStatus::Revoked);
    assert!(link.revoked_at.is_some());
    assert_eq!(link.revoked_by_user_uuid, Some(org(30)));
}

#[tokio::test]
async fn list_returns_grouped_counterparties_without_user_rows() {
    let server = MockServer::start();
    let host = org(10);
    let mock = server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/v1/orgs/{host}/connections"))
            .header("Authorization", "Bearer admin");
        then.status(200).json_body(json!({
            "active": [{
                "connection_id": org(1),
                "org_uuid": org(20),
                "org_name": "Partner",
                "verified_domain": "partner.example",
                "status": "active",
                "dlp_watermarked": true,
                "relay_memory_isolated": true,
                "default_external_chat_policy": "readonly_archive",
                "monitor_privacy_ceiling": "listen_with_badge"
            }],
            "pending_incoming": [],
            "pending_outgoing": [{
                "connection_id": org(2),
                "org_uuid": org(21),
                "org_name": "Other",
                "status": "pending",
                "dlp_watermarked": true,
                "relay_memory_isolated": true,
                "default_external_chat_policy": "session_only",
                "monitor_privacy_ceiling": "knock_only"
            }],
            "recently_revoked": []
        }));
    });

    let list = make_client(&server)
        .list_org_connections("admin", host)
        .await
        .unwrap();
    mock.assert();
    assert_eq!(list.active.len(), 1);
    assert_eq!(list.active[0].org_name, "Partner");
    assert_eq!(
        list.active[0].default_external_chat_policy,
        ExternalChatPolicy::ReadonlyArchive
    );
    assert_eq!(
        list.active[0].monitor_privacy_ceiling,
        MonitorPrivacyCeiling::ListenWithBadge
    );
    assert_eq!(
        list.pending_outgoing[0].status,
        OrgConnectionStatus::Pending
    );
    assert!(list.pending_outgoing[0].verified_domain.is_none());
    assert!(list.pending_incoming.is_empty());
    assert!(list.recently_revoked.is_empty());
    let rendered = serde_json::to_value(&list).unwrap();
    assert!(rendered["active"][0].get("user_uuid").is_none());
    assert!(rendered["active"][0].get("email").is_none());
}

#[tokio::test]
async fn policy_get_defaults_and_put_replaces_ceiling() {
    let server = MockServer::start();
    let host = org(10);
    let path = format!("/api/v1/orgs/{host}/connect-policy");

    let get_mock = server.mock(|when, then| {
        when.method(GET)
            .path(path.clone())
            .header("Authorization", "Bearer admin");
        then.status(200).json_body(json!({
            "org_uuid": host,
            "handshake_policy": "admins_only",
            "monitor_privacy_ceiling": "knock_only",
            "allowed_domains": [],
            "default_external_chat_policy": "session_only",
            "enforce_dlp_watermark": true,
            "isolate_relay_memory": true,
            "configured": false
        }));
    });
    let client = make_client(&server);
    let policy = client.get_org_connect_policy("admin", host).await.unwrap();
    get_mock.assert();
    assert!(!policy.configured);
    assert_eq!(
        policy.monitor_privacy_ceiling,
        MonitorPrivacyCeiling::KnockOnly
    );
    assert_eq!(policy.handshake_policy, ConnectHandshakePolicy::AdminsOnly);

    let req = UpdateOrgConnectPolicyRequest {
        handshake_policy: ConnectHandshakePolicy::Open,
        monitor_privacy_ceiling: MonitorPrivacyCeiling::PulseOnly,
        allowed_domains: vec!["partner.example".into()],
        default_external_chat_policy: ExternalChatPolicy::ConnectPersistent,
        enforce_dlp_watermark: true,
        isolate_relay_memory: true,
    };
    let put_mock = server.mock(|when, then| {
        when.method(PUT)
            .path(path)
            .header("Authorization", "Bearer admin")
            .json_body(json!({
                "handshake_policy": "open",
                "monitor_privacy_ceiling": "pulse_only",
                "allowed_domains": ["partner.example"],
                "default_external_chat_policy": "connect_persistent",
                "enforce_dlp_watermark": true,
                "isolate_relay_memory": true
            }));
        then.status(200).json_body(json!({
            "org_uuid": host,
            "handshake_policy": "open",
            "monitor_privacy_ceiling": "pulse_only",
            "allowed_domains": ["partner.example"],
            "default_external_chat_policy": "connect_persistent",
            "enforce_dlp_watermark": true,
            "isolate_relay_memory": true,
            "updated_at": "2026-12-09T14:00:00Z",
            "configured": true
        }));
    });
    let updated = client
        .update_org_connect_policy("admin", host, &req)
        .await
        .unwrap();
    put_mock.assert();
    assert!(updated.configured);
    assert_eq!(
        updated.monitor_privacy_ceiling,
        MonitorPrivacyCeiling::PulseOnly
    );
    assert_eq!(updated.allowed_domains, vec!["partner.example".to_string()]);
}

#[tokio::test]
async fn policy_update_forbidden_is_403() {
    let server = MockServer::start();
    let host = org(10);
    server.mock(|when, then| {
        when.method(PUT)
            .path(format!("/api/v1/orgs/{host}/connect-policy"));
        then.status(403)
            .json_body(json!({"error": "Caller is not an admin of the organisation"}));
    });
    let req = UpdateOrgConnectPolicyRequest {
        handshake_policy: ConnectHandshakePolicy::AdminsOnly,
        monitor_privacy_ceiling: MonitorPrivacyCeiling::KnockOnly,
        allowed_domains: vec![],
        default_external_chat_policy: ExternalChatPolicy::SessionOnly,
        enforce_dlp_watermark: true,
        isolate_relay_memory: true,
    };
    let err = make_client(&server)
        .update_org_connect_policy("member", host, &req)
        .await
        .unwrap_err();
    assert_api(err, 403, "Caller is not an admin of the organisation");
}

fn verify_path(host: Uuid, external: Uuid, user: Uuid) -> String {
    format!("/api/v1/orgs/{host}/connections/verify-member/{external}/{user}")
}

#[tokio::test]
async fn verify_member_true_returns_org_governance_not_user_identity() {
    let server = MockServer::start();
    let host = org(10);
    let external = org(20);
    let user = org(40);
    let ok = server.mock(|when, then| {
        when.method(GET)
            .path(verify_path(host, external, user))
            .header("Authorization", "Bearer host-member");
        then.status(200).json_body(json!({
            "verified": true,
            "org_uuid": external,
            "org_name": "Partner",
            "verified_domain": "partner.example",
            "dlp_watermarked": true,
            "relay_memory_isolated": true,
            "monitor_privacy_ceiling": "knock_only"
        }));
    });
    let verified = make_client(&server)
        .verify_connected_member("host-member", host, external, user)
        .await
        .unwrap();
    ok.assert();
    assert!(verified.verified);
    assert_eq!(verified.org_name.as_deref(), Some("Partner"));
    assert_eq!(
        verified.monitor_privacy_ceiling,
        Some(MonitorPrivacyCeiling::KnockOnly)
    );
    let rendered = serde_json::to_value(&verified).unwrap();
    assert!(rendered.get("user_uuid").is_none());
    assert!(rendered.get("email").is_none());
}

#[tokio::test]
async fn verify_member_false_omits_identity_fields() {
    let server = MockServer::start();
    let host = org(10);
    let external = org(20);
    let user = org(40);
    server.mock(|when, then| {
        when.method(GET)
            .path(verify_path(host, external, user))
            .header("Authorization", "Bearer host-member");
        then.status(200).json_body(json!({"verified": false}));
    });
    let negative = make_client(&server)
        .verify_connected_member("host-member", host, external, user)
        .await
        .unwrap();
    assert_eq!(
        negative,
        ConnectedMemberVerification {
            verified: false,
            org_uuid: None,
            org_name: None,
            verified_domain: None,
            dlp_watermarked: None,
            relay_memory_isolated: None,
            monitor_privacy_ceiling: None,
        }
    );
    assert_eq!(
        serde_json::to_value(&negative).unwrap(),
        json!({"verified": false})
    );
}

#[tokio::test]
async fn verify_member_outsider_is_403() {
    let server = MockServer::start();
    let host = org(10);
    let external = org(20);
    let user = org(40);
    server.mock(|when, then| {
        when.method(GET).path(verify_path(host, external, user));
        then.status(403)
            .json_body(json!({"error": "Caller is not a member of the host org"}));
    });
    let err = make_client(&server)
        .verify_connected_member("outsider", host, external, user)
        .await
        .unwrap_err();
    assert_api(err, 403, "Caller is not a member of the host org");
}

#[tokio::test]
async fn resolve_target_email_verified_org_and_domain_guest_fallback() {
    let server = MockServer::start();
    let email_mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/connect/resolve-target")
            .header("Authorization", "Bearer user")
            .json_body(json!({"email": "ada@partner.example"}));
        then.status(200).json_body(json!({
            "kind": "verified_org",
            "org_uuid": org(20),
            "org_name": "Partner",
            "verified_domain": "partner.example"
        }));
    });
    let client = make_client(&server);
    let resolved = client
        .resolve_connect_target("user", "ada@partner.example")
        .await
        .unwrap();
    email_mock.assert();
    match resolved {
        ConnectTargetResolution::VerifiedOrg {
            org_uuid,
            org_name,
            verified_domain,
        } => {
            assert_eq!(org_uuid, org(20));
            assert_eq!(org_name, "Partner");
            assert_eq!(verified_domain, "partner.example");
        }
        ConnectTargetResolution::GuestFallback => panic!("expected a verified org"),
    }

    let guest = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/connect/resolve-target")
            .header("Authorization", "Bearer user")
            .json_body(json!({"domain": "unknown.example"}));
        then.status(200)
            .json_body(json!({"kind": "guest_fallback"}));
    });
    let fallback = client
        .resolve_connect_target("user", "unknown.example")
        .await
        .unwrap();
    guest.assert();
    assert_eq!(fallback, ConnectTargetResolution::GuestFallback);
    let rendered = serde_json::to_value(&fallback).unwrap();
    assert_eq!(rendered, json!({"kind": "guest_fallback"}));
    assert!(rendered.get("email").is_none());
    assert!(rendered.get("user_uuid").is_none());
}

#[tokio::test]
async fn declined_status_round_trips_through_the_client_payload() {
    let raw = connection_json("declined");
    let link: buttrbase_sdk::OrgConnection = serde_json::from_value(raw).unwrap();
    assert_eq!(link.status, OrgConnectionStatus::Declined);
    assert_eq!(link.status.as_str(), "declined");
    let again = serde_json::to_value(&link).unwrap();
    assert_eq!(again["status"], "declined");
    assert_eq!(again["handshake_policy"], "admins_only");
}

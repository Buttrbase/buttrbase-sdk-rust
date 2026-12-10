#![forbid(unsafe_code)]

//! HTTP mocks for the org administration surface: session listing and
//! revoke-all, roster, ownership transfer, leave, org access, org lookup,
//! workspace roles, and per-member permission overrides.
//!
//! Every test pins method + path + auth header, and request bodies are pinned
//! with httpmock's strict `json_body` match. Routes whose backend handler is
//! not on `main` yet (ownership, leave, roles, member permissions) are tested
//! with both `{"data": …}` and bare responses.

use buttrbase_sdk::{
    ButtrBaseClient, CreateOrgRoleRequest, Error, MemberPermissionOverrides,
    TransferOwnershipRequest, UpdateOrgMemberRequest, UpdateOrgRoleRequest,
};
use httpmock::prelude::*;
use httpmock::Method::PATCH;
use serde_json::{json, Value};
use uuid::Uuid;

const BEARER: &str = "Bearer admin-tok";

fn make_client(server: &MockServer) -> ButtrBaseClient {
    ButtrBaseClient::with_base_url("bb_test_cid_org", "bb_test_sk_org", server.base_url())
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn org() -> Uuid {
    id(0x0A)
}

fn user() -> Uuid {
    id(0x0B)
}

fn assert_api(err: Error, status: u16, message: &str) {
    match err {
        Error::Api {
            status: got,
            message: msg,
            ..
        } => {
            assert_eq!(got, status);
            assert_eq!(msg, message);
        }
        other => panic!("expected Error::Api, got {other:?}"),
    }
}

// ── Sessions ──────────────────────────────────────────────────────────────

fn session_json(jti: &str, current: bool) -> Value {
    json!({
        "session_id": jti,
        "user_uuid": user(),
        "org_uuid": org(),
        "app_uuid": id(0xA9),
        "ip": "203.0.113.7",
        "user_agent": "HumChat/1.0",
        "method": "otp",
        "created_at": "2026-12-10T09:00:00Z",
        "last_seen_at": "2026-12-10T10:00:00Z",
        "expires_at": "2027-01-09T09:00:00Z",
        "current": current
    })
}

#[tokio::test]
async fn list_org_sessions_gets_admin_route() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/admin/orgs/{}/sessions", org()))
            .header("authorization", BEARER);
        then.status(200).json_body(json!({
            "data": [session_json("jti-1", true), session_json("jti-2", false)]
        }));
    });
    let sessions = make_client(&server)
        .list_org_sessions("admin-tok", org())
        .await
        .unwrap();
    mock.assert();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].session_id, "jti-1");
    assert!(sessions[0].current);
    assert_eq!(sessions[1].method.as_deref(), Some("otp"));
    assert_eq!(sessions[1].org_uuid, Some(org()));
}

#[tokio::test]
async fn revoke_org_sessions_posts_admin_route() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/admin/orgs/{}/sessions/revoke-all", org()))
            .header("authorization", BEARER);
        then.status(200).json_body(json!({
            "data": { "revoked": 2, "sessions": ["jti-2", "jti-3"], "kept": "jti-1" }
        }));
    });
    let outcome = make_client(&server)
        .revoke_org_sessions("admin-tok", org())
        .await
        .unwrap();
    mock.assert();
    assert_eq!(outcome.revoked, 2);
    assert_eq!(outcome.sessions, vec!["jti-2", "jti-3"]);
    assert_eq!(outcome.kept.as_deref(), Some("jti-1"));
}

#[tokio::test]
async fn revoke_org_user_sessions_posts_per_user_route() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path(format!(
                "/api/admin/orgs/{}/users/{}/sessions/revoke-all",
                org(),
                user()
            ))
            .header("authorization", BEARER);
        then.status(200).json_body(json!({
            "data": { "revoked": 0, "sessions": [], "kept": null }
        }));
    });
    let outcome = make_client(&server)
        .revoke_org_user_sessions("admin-tok", org(), user())
        .await
        .unwrap();
    mock.assert();
    assert_eq!(outcome.revoked, 0);
    assert!(outcome.kept.is_none());
}

#[tokio::test]
async fn revoke_org_sessions_maps_forbidden() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/admin/orgs/{}/sessions/revoke-all", org()));
        then.status(403).json_body(json!({ "error": "Forbidden" }));
    });
    let err = make_client(&server)
        .revoke_org_sessions("member-tok", org())
        .await
        .unwrap_err();
    assert_api(err, 403, "Forbidden");
}

// ── Members ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn list_org_members_gets_v2_route_and_tolerates_redaction() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/v2/organizations/{}/members", org()))
            .header("authorization", BEARER);
        then.status(200).json_body(json!({
            "data": [
                {
                    "user_uuid": user(),
                    "email": "ada@example.com",
                    "fullname": "Ada Lovelace",
                    "username": "ada",
                    "role": "owner",
                    "status": "active",
                    "created": "2026-01-01T00:00:00Z",
                    "last_login": "2026-12-10T08:00:00Z"
                },
                // Non-admin view: admin-only fields absent, legacy null role.
                { "user_uuid": id(0x0C), "email": "bo@example.com", "role": null, "status": "inactive" }
            ]
        }));
    });
    let members = make_client(&server)
        .list_org_members("admin-tok", org())
        .await
        .unwrap();
    mock.assert();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0].role.as_deref(), Some("owner"));
    assert!(members[0].last_login.is_some());
    assert!(members[1].role.is_none());
    assert!(members[1].last_login.is_none());
    assert_eq!(members[1].status, "inactive");
}

#[tokio::test]
async fn update_org_member_patches_with_only_set_fields() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(PATCH)
            .path(format!(
                "/api/v2/organizations/{}/members/{}",
                org(),
                user()
            ))
            .header("authorization", BEARER)
            .json_body(json!({ "role": "admin" }));
        then.status(200).json_body(json!({
            "data": { "user_uuid": user(), "role": "admin", "status": "active" }
        }));
    });
    let req = UpdateOrgMemberRequest {
        role: Some("admin".into()),
        active: None,
    };
    let member = make_client(&server)
        .update_org_member("admin-tok", org(), user(), &req)
        .await
        .unwrap();
    mock.assert();
    assert_eq!(member.role.as_deref(), Some("admin"));
}

#[tokio::test]
async fn update_org_member_deactivate_body() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(PATCH)
            .path(format!(
                "/api/v2/organizations/{}/members/{}",
                org(),
                user()
            ))
            .json_body(json!({ "active": false }));
        then.status(200).json_body(json!({
            "data": { "user_uuid": user(), "role": "member", "status": "inactive" }
        }));
    });
    let req = UpdateOrgMemberRequest {
        role: None,
        active: Some(false),
    };
    let member = make_client(&server)
        .update_org_member("admin-tok", org(), user(), &req)
        .await
        .unwrap();
    mock.assert();
    assert_eq!(member.status, "inactive");
}

#[tokio::test]
async fn remove_org_member_deletes_v2_route() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(DELETE)
            .path(format!(
                "/api/v2/organizations/{}/members/{}",
                org(),
                user()
            ))
            .header("authorization", BEARER);
        then.status(204);
    });
    make_client(&server)
        .remove_org_member("admin-tok", org(), user())
        .await
        .unwrap();
    mock.assert();
}

#[tokio::test]
async fn remove_org_member_last_owner_is_api_error() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(DELETE).path(format!(
            "/api/v2/organizations/{}/members/{}",
            org(),
            user()
        ));
        then.status(400)
            .json_body(json!({ "error": "cannot remove the organization's last owner" }));
    });
    let err = make_client(&server)
        .remove_org_member("admin-tok", org(), user())
        .await
        .unwrap_err();
    assert_api(err, 400, "cannot remove the organization's last owner");
}

// ── Ownership & leave ─────────────────────────────────────────────────────

fn transfer_result() -> Value {
    json!({
        "transferred": true,
        "org_uuid": org(),
        "new_owner_uuid": user(),
        "previous_owner_uuid": id(0x0D),
        "previous_owner_role": "member"
    })
}

#[tokio::test]
async fn transfer_ownership_posts_exact_body_bare_response() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v2/organizations/{}/ownership", org()))
            .header("authorization", BEARER)
            .json_body(json!({ "new_owner_uuid": user(), "previous_owner_role": "member" }));
        then.status(200).json_body(transfer_result());
    });
    let req = TransferOwnershipRequest {
        new_owner_uuid: user(),
        previous_owner_role: Some("member".into()),
    };
    let result = make_client(&server)
        .transfer_ownership("admin-tok", org(), &req)
        .await
        .unwrap();
    mock.assert();
    assert!(result.transferred);
    assert_eq!(result.new_owner_uuid, user());
    assert_eq!(result.previous_owner_uuid, Some(id(0x0D)));
    assert_eq!(result.previous_owner_role.as_deref(), Some("member"));
}

#[tokio::test]
async fn transfer_ownership_default_role_and_wrapped_response() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v2/organizations/{}/ownership", org()))
            .json_body(json!({ "new_owner_uuid": user(), "previous_owner_role": null }));
        then.status(200)
            .json_body(json!({ "data": transfer_result() }));
    });
    let req = TransferOwnershipRequest {
        new_owner_uuid: user(),
        previous_owner_role: None,
    };
    let result = make_client(&server)
        .transfer_ownership("admin-tok", org(), &req)
        .await
        .unwrap();
    mock.assert();
    assert!(result.transferred);
}

#[tokio::test]
async fn transfer_ownership_self_transfer_is_api_error() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v2/organizations/{}/ownership", org()));
        then.status(400)
            .json_body(json!({ "error": "cannot transfer ownership to yourself" }));
    });
    let req = TransferOwnershipRequest {
        new_owner_uuid: user(),
        previous_owner_role: None,
    };
    let err = make_client(&server)
        .transfer_ownership("admin-tok", org(), &req)
        .await
        .unwrap_err();
    assert_api(err, 400, "cannot transfer ownership to yourself");
}

#[tokio::test]
async fn leave_org_posts_and_accepts_both_envelopes() {
    for body in [
        json!({ "left": true, "org_uuid": org() }),
        json!({ "data": { "left": true, "org_uuid": org() } }),
    ] {
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(POST)
                .path(format!("/api/v2/organizations/{}/leave", org()))
                .header("authorization", "Bearer member-tok");
            then.status(200).json_body(body.clone());
        });
        let result = make_client(&server)
            .leave_org("member-tok", org())
            .await
            .unwrap();
        mock.assert();
        assert!(result.left);
        assert_eq!(result.org_uuid, org());
    }
}

#[tokio::test]
async fn leave_org_last_owner_is_api_error() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v2/organizations/{}/leave", org()));
        then.status(400).json_body(json!({
            "error": "Transfer ownership before leaving this organization"
        }));
    });
    let err = make_client(&server)
        .leave_org("owner-tok", org())
        .await
        .unwrap_err();
    assert_api(
        err,
        400,
        "Transfer ownership before leaving this organization",
    );
}

// ── Access & lookup ───────────────────────────────────────────────────────

#[tokio::test]
async fn get_org_access_gets_access_route() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/organizations/{}/access", org()))
            .header("authorization", BEARER);
        then.status(200).json_body(json!({
            "data": {
                "user_uuid": user(),
                "org_uuid": org(),
                "role": "member",
                "permissions": ["humchat:files:download", "humchat:files:view_inline"],
                "accepted_invitation_ids": [12],
                "actor_type": "user"
            }
        }));
    });
    let access = make_client(&server)
        .get_org_access("admin-tok", org())
        .await
        .unwrap();
    mock.assert();
    assert_eq!(access.role.as_deref(), Some("member"));
    assert_eq!(access.permissions.len(), 2);
    assert_eq!(access.accepted_invitation_ids, vec![12]);
    assert_eq!(access.actor_type.as_deref(), Some("user"));
    assert!(access.app_name.is_none());
}

#[tokio::test]
async fn get_org_access_app_principal_has_no_role() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/organizations/{}/access", org()));
        then.status(200).json_body(json!({
            "data": {
                "user_uuid": id(0xB07),
                "org_uuid": org(),
                "permissions": ["crm:read"],
                "accepted_invitation_ids": [],
                "actor_type": "app",
                "app_name": "Loan Bot"
            }
        }));
    });
    let access = make_client(&server)
        .get_org_access("app-tok", org())
        .await
        .unwrap();
    assert!(access.role.is_none());
    assert_eq!(access.app_name.as_deref(), Some("Loan Bot"));
}

#[tokio::test]
async fn get_org_access_non_member_is_forbidden() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET)
            .path(format!("/api/organizations/{}/access", org()));
        then.status(403).json_body(json!({ "error": "Forbidden" }));
    });
    let err = make_client(&server)
        .get_org_access("outsider-tok", org())
        .await
        .unwrap_err();
    assert_api(err, 403, "Forbidden");
}

#[tokio::test]
async fn lookup_organizations_posts_email_and_app_uuid() {
    let server = MockServer::start();
    let app = id(0xA9);
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/auth/organizations/lookup")
            .header_exists("authorization")
            .json_body(json!({ "email": "ada@example.com", "app_uuid": app }));
        then.status(200).json_body(json!({
            "list": ["Acme", "Globex"],
            "details": [
                { "name": "Acme", "org_uuid": org() },
                { "name": "Globex", "org_uuid": id(0x0E) }
            ]
        }));
    });
    let result = make_client(&server)
        .lookup_organizations("ada@example.com", app)
        .await
        .unwrap();
    mock.assert();
    assert_eq!(result.list, vec!["Acme", "Globex"]);
    assert_eq!(result.details[0].org_uuid, org());
    assert_eq!(result.details[1].name, "Globex");
}

#[tokio::test]
async fn lookup_organizations_no_membership_is_400() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST).path("/api/auth/organizations/lookup");
        then.status(400).json_body(json!({
            "error": "User is not part of any organization in HumChat. Please contact an admin to request an invitation."
        }));
    });
    let err = make_client(&server)
        .lookup_organizations("nobody@example.com", id(0xA9))
        .await
        .unwrap_err();
    match err {
        Error::Api { status, .. } => assert_eq!(status, 400),
        other => panic!("expected Error::Api, got {other:?}"),
    }
}

// ── Workspace roles ───────────────────────────────────────────────────────

fn role_json() -> Value {
    json!({
        "id": 42,
        "name": "agent",
        "permissions": ["humchat:files:view_inline", "humchat:whatsapp:reassign"],
        "description": "Front-line agent"
    })
}

#[tokio::test]
async fn list_org_roles_accepts_both_envelopes() {
    for body in [json!({ "data": [role_json()] }), json!([role_json()])] {
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET)
                .path(format!("/api/v2/organizations/{}/roles", org()))
                .header("authorization", BEARER);
            then.status(200).json_body(body.clone());
        });
        let roles = make_client(&server)
            .list_org_roles("admin-tok", org())
            .await
            .unwrap();
        mock.assert();
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].id, 42);
        assert_eq!(roles[0].permissions.len(), 2);
    }
}

#[tokio::test]
async fn create_org_role_posts_exact_body() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v2/organizations/{}/roles", org()))
            .header("authorization", BEARER)
            .json_body(json!({
                "name": "agent",
                "permissions": ["humchat:files:view_inline", "humchat:whatsapp:reassign"],
                "description": "Front-line agent"
            }));
        then.status(201).json_body(json!({ "data": role_json() }));
    });
    let req = CreateOrgRoleRequest {
        name: "agent".into(),
        permissions: vec![
            "humchat:files:view_inline".into(),
            "humchat:whatsapp:reassign".into(),
        ],
        description: Some("Front-line agent".into()),
    };
    let role = make_client(&server)
        .create_org_role("admin-tok", org(), &req)
        .await
        .unwrap();
    mock.assert();
    assert_eq!(role.name, "agent");
}

#[tokio::test]
async fn create_org_role_reserved_name_is_api_error() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST)
            .path(format!("/api/v2/organizations/{}/roles", org()));
        then.status(400)
            .json_body(json!({ "error": "role name is reserved" }));
    });
    let req = CreateOrgRoleRequest {
        name: "owner".into(),
        ..Default::default()
    };
    let err = make_client(&server)
        .create_org_role("admin-tok", org(), &req)
        .await
        .unwrap_err();
    assert_api(err, 400, "role name is reserved");
}

#[tokio::test]
async fn update_org_role_patches_role_id_with_only_set_fields() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(PATCH)
            .path(format!("/api/v2/organizations/{}/roles/42", org()))
            .header("authorization", BEARER)
            .json_body(json!({ "permissions": ["humchat:files:view_inline"] }));
        then.status(200).json_body(role_json());
    });
    let req = UpdateOrgRoleRequest {
        permissions: Some(vec!["humchat:files:view_inline".into()]),
        ..Default::default()
    };
    let role = make_client(&server)
        .update_org_role("admin-tok", org(), 42, &req)
        .await
        .unwrap();
    mock.assert();
    assert_eq!(role.id, 42);
}

#[tokio::test]
async fn delete_org_role_deletes_role_id() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(DELETE)
            .path(format!("/api/v2/organizations/{}/roles/42", org()))
            .header("authorization", BEARER);
        then.status(204);
    });
    make_client(&server)
        .delete_org_role("admin-tok", org(), 42)
        .await
        .unwrap();
    mock.assert();
}

// ── Member permission overrides ───────────────────────────────────────────

fn permissions_path() -> String {
    format!(
        "/api/v2/organizations/{}/members/{}/permissions",
        org(),
        user()
    )
}

#[tokio::test]
async fn get_member_permissions_accepts_both_envelopes() {
    let payload = json!({
        "org_uuid": org(),
        "user_uuid": user(),
        "allow": ["humchat:whatsapp:privacy_ops"],
        "deny": ["humchat:files:download", "humchat:files:download_sensitive"]
    });
    for body in [json!({ "data": payload.clone() }), payload.clone()] {
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET)
                .path(permissions_path())
                .header("authorization", BEARER);
            then.status(200).json_body(body.clone());
        });
        let perms = make_client(&server)
            .get_member_permissions("admin-tok", org(), user())
            .await
            .unwrap();
        mock.assert();
        assert_eq!(perms.user_uuid, Some(user()));
        assert_eq!(perms.allow, vec!["humchat:whatsapp:privacy_ops"]);
        assert_eq!(perms.deny.len(), 2);
    }
}

#[tokio::test]
async fn put_member_permissions_puts_allow_and_deny() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(PUT)
            .path(permissions_path())
            .header("authorization", BEARER)
            .json_body(json!({
                "allow": [],
                "deny": ["humchat:files:download", "humchat:files:download_sensitive"]
            }));
        then.status(200).json_body(json!({
            "data": {
                "allow": [],
                "deny": ["humchat:files:download", "humchat:files:download_sensitive"]
            }
        }));
    });
    let req = MemberPermissionOverrides {
        allow: vec![],
        deny: vec![
            "humchat:files:download".into(),
            "humchat:files:download_sensitive".into(),
        ],
    };
    let perms = make_client(&server)
        .put_member_permissions("admin-tok", org(), user(), &req)
        .await
        .unwrap();
    mock.assert();
    assert!(perms.allow.is_empty());
    assert_eq!(perms.deny, req.deny);
}

#[tokio::test]
async fn put_member_permissions_owner_target_is_forbidden() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(PUT).path(permissions_path());
        then.status(403).json_body(json!({ "error": "Forbidden" }));
    });
    let err = make_client(&server)
        .put_member_permissions(
            "admin-tok",
            org(),
            user(),
            &MemberPermissionOverrides::default(),
        )
        .await
        .unwrap_err();
    assert_api(err, 403, "Forbidden");
}

#[tokio::test]
async fn member_permissions_unexpected_shape_is_an_error_not_empty() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path(permissions_path());
        then.status(200)
            .json_body(json!({ "data": { "overrides": [] } }));
    });
    let err = make_client(&server)
        .get_member_permissions("admin-tok", org(), user())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Unexpected { status: 200, .. }),
        "got {err:?}"
    );
}

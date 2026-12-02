//! SCIM 2.0 provisioning endpoint (`/scim/v2`) for the fixed-scope management gateway.
//!
//! Authentication is one static bearer token, compared in constant time against the SHA-256 held in
//! `JANI_CLOUD_SCIM_TOKEN_SHA256`; the token itself is never stored. No cookie or browser session is
//! consulted, so a signed-in person cannot reach these routes by being logged in. When the variable
//! is unset the routes answer 404.
//!
//! What a directory may and may not do:
//! * Groups: create, replace, patch (members and displayName) and delete. Membership changes flow
//!   through the same reconciliation as manager edits, so a bound group's role follows its members.
//! * Users: only deactivation matters. `externalId` must be the person's ifinsta subject; the SCIM
//!   `id` is the principal reference derived from this gateway's exact issuer and client. Creating or
//!   activating a user grants nothing: roles come only from group bindings or offline enrolment, and
//!   deactivation is a permanent tombstone for the tenant.
//! * The tenant is always the bound tenant. Nothing in a request can name another.
use crate::{
    organisation::{valid_id, Scope},
    App,
};
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use jani_store::dispatch::{
    principal_ref,
    scim::{self, GroupPatch, ScimGroup, MAX_BODY},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for a lowercase-hex SHA-256, the only accepted form of the configured token hash.
pub fn valid_token_hash(s: &str) -> bool {
    is_digest(s)
}

fn respond(status: StatusCode, body: Option<Value>) -> Response {
    let mut r = match body {
        Some(b) => (status, axum::Json(b)).into_response(),
        None => status.into_response(),
    };
    if r.headers().contains_key(header::CONTENT_TYPE) {
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/scim+json"),
        );
    }
    crate::headers(r, None)
}

fn problem(status: StatusCode, detail: &str, scim_type: Option<&str>) -> Response {
    let mut b = json!({"schemas":[ERROR],"status":status.as_str(),"detail":detail});
    if let Some(t) = scim_type {
        b["scimType"] = json!(t);
    }
    respond(status, Some(b))
}

/// Maps a parser or store code to a SCIM error. Anything that is not a stable symbolic code is an
/// infrastructure fault and carries no detail.
fn failure(code: &str) -> Response {
    let symbolic = code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !symbolic {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable", None);
    }
    if code == "SCIM_PATCH_UNSUPPORTED" {
        problem(StatusCode::NOT_IMPLEMENTED, code, None)
    } else if code.starts_with("SCIM_") || code.ends_with("_INVALID") {
        problem(StatusCode::BAD_REQUEST, code, Some("invalidValue"))
    } else if code.ends_with("NOT_FOUND") {
        problem(StatusCode::NOT_FOUND, code, None)
    } else {
        problem(StatusCode::CONFLICT, code, None)
    }
}

fn group_resource(g: &ScimGroup) -> Value {
    json!({
        "schemas":[GROUP],"id":g.group_id,"externalId":g.group_id,"displayName":g.display_name,
        "members":g.members.iter().map(|m| json!({"value":m})).collect::<Vec<_>>(),
        "meta":{"resourceType":"Group"}
    })
}

fn user_resource(principal: &str, external_id: Option<&str>, active: bool) -> Value {
    let mut v =
        json!({"schemas":[USER],"id":principal,"active":active,"meta":{"resourceType":"User"}});
    if let Some(e) = external_id {
        v["externalId"] = json!(e);
    }
    v
}

fn list(resources: Vec<Value>) -> Value {
    json!({"schemas":[LIST],"totalResults":resources.len(),"startIndex":1,"itemsPerPage":resources.len(),"Resources":resources})
}

/// Extracts `<value>` from the only filter form supported: `externalId eq "<value>"`.
fn external_id_filter(filter: Option<&str>) -> Option<&str> {
    let v = filter?
        .strip_prefix("externalId eq \"")?
        .strip_suffix('"')?;
    (!v.is_empty() && v.len() <= 256 && !v.contains('"') && !v.chars().any(char::is_control))
        .then_some(v)
}

/// One SCIM operation after routing. `id` values are validated by `route`.
#[derive(Debug)]
pub enum Op {
    GroupCreate,
    GroupGet(String),
    GroupList(Option<String>),
    GroupReplace(String),
    GroupPatch(String),
    GroupDelete(String),
    UserCreate,
    UserGet(String),
    UserList(Option<String>),
    UserReplace(String),
    UserPatch(String),
    UserDelete(String),
}

/// Applies one operation to the bound scope. Pure with respect to HTTP so it can be tested directly.
pub fn dispatch(scope: &Scope, op: Op, body: &[u8]) -> Response {
    let tenant = scope.tenant();
    let (issuer, client) = scope.rp();
    let mut db = match scope.open() {
        Ok(db) => db,
        Err(_) => return problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable", None),
    };
    let user_principal = |external: &str| principal_ref(issuer, client, external);
    let apply_user =
        |db: &mut jani_store::dispatch::DispatchStore, principal: &str, active: bool| {
            if active {
                Ok(())
            } else {
                db.scim_deactivate_principal(tenant, principal)
            }
        };
    match op {
        Op::GroupCreate | Op::GroupReplace(_) => {
            let g = match scim::parse_group(body) {
                Ok(g) => g,
                Err(e) => return failure(&e),
            };
            if let Op::GroupReplace(path) = &op {
                if *path != g.group_id {
                    return problem(
                        StatusCode::BAD_REQUEST,
                        "SCIM_GROUP_ID_IMMUTABLE",
                        Some("mutability"),
                    );
                }
            }
            match db.scim_put_group(tenant, &g) {
                Ok(r) => {
                    if !r.conflicts.is_empty() {
                        tracing::warn!(
                            group = %g.group_id, conflicts = r.conflicts.len(),
                            "SCIM group push left role conflicts unchanged"
                        );
                    }
                    let status = if matches!(op, Op::GroupCreate) {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    };
                    respond(status, Some(group_resource(&g)))
                }
                Err(e) => failure(&e),
            }
        }
        Op::GroupGet(id) => match db.scim_get_group(tenant, &id) {
            Ok(Some(g)) => respond(StatusCode::OK, Some(group_resource(&g))),
            Ok(None) => failure("GROUP_NOT_FOUND"),
            Err(e) => failure(&e),
        },
        Op::GroupList(filter) => {
            // Only `externalId eq` is supported; any other filter lists nothing rather than everything.
            let found = match external_id_filter(filter.as_deref()) {
                Some(id) if valid_id(id) => db.scim_get_group(tenant, id),
                _ => Ok(None),
            };
            match found {
                Ok(g) => respond(
                    StatusCode::OK,
                    Some(list(g.iter().map(group_resource).collect())),
                ),
                Err(e) => failure(&e),
            }
        }
        Op::GroupPatch(id) => {
            let ops: Vec<GroupPatch> = match scim::parse_group_patch(body) {
                Ok(o) => o,
                Err(e) => return failure(&e),
            };
            match db.scim_patch_group(tenant, &id, &ops) {
                Ok(r) => {
                    if !r.conflicts.is_empty() {
                        tracing::warn!(
                            group = %id, conflicts = r.conflicts.len(),
                            "SCIM group patch left role conflicts unchanged"
                        );
                    }
                    respond(StatusCode::NO_CONTENT, None)
                }
                Err(e) => failure(&e),
            }
        }
        Op::GroupDelete(id) => match db.scim_delete_group(tenant, &id) {
            Ok(_) => respond(StatusCode::NO_CONTENT, None),
            Err(e) => failure(&e),
        },
        Op::UserCreate | Op::UserReplace(_) => {
            let u = match scim::parse_user(body) {
                Ok(u) => u,
                Err(e) => return failure(&e),
            };
            let principal = match user_principal(&u.external_id) {
                Ok(p) => p,
                Err(_) => return failure("SCIM_EXTERNAL_ID_INVALID"),
            };
            if let Op::UserReplace(path) = &op {
                if *path != principal {
                    return problem(
                        StatusCode::BAD_REQUEST,
                        "SCIM_USER_ID_IMMUTABLE",
                        Some("mutability"),
                    );
                }
            }
            if let Err(e) = apply_user(&mut db, &principal, u.active) {
                return failure(&e);
            }
            // Report what is true: a tombstoned person stays inactive even if the push says active.
            let active = db
                .scim_principal_active(tenant, &principal)
                .unwrap_or(false);
            let status = if matches!(op, Op::UserCreate) {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            respond(
                status,
                Some(user_resource(&principal, Some(&u.external_id), active)),
            )
        }
        Op::UserGet(id) => match db.scim_principal_active(tenant, &id) {
            Ok(active) => respond(StatusCode::OK, Some(user_resource(&id, None, active))),
            Err(e) => failure(&e),
        },
        Op::UserList(filter) => {
            let Some(external) = external_id_filter(filter.as_deref()) else {
                return respond(StatusCode::OK, Some(list(Vec::new())));
            };
            let Ok(principal) = user_principal(external) else {
                return respond(StatusCode::OK, Some(list(Vec::new())));
            };
            match db.scim_principal_active(tenant, &principal) {
                Ok(active) => respond(
                    StatusCode::OK,
                    Some(list(vec![user_resource(
                        &principal,
                        Some(external),
                        active,
                    )])),
                ),
                Err(e) => failure(&e),
            }
        }
        Op::UserPatch(id) => {
            let active = match scim::parse_user_patch(body) {
                Ok(a) => a,
                Err(e) => return failure(&e),
            };
            if let Err(e) = apply_user(&mut db, &id, active) {
                return failure(&e);
            }
            let now_active = db.scim_principal_active(tenant, &id).unwrap_or(false);
            respond(StatusCode::OK, Some(user_resource(&id, None, now_active)))
        }
        Op::UserDelete(id) => match db.scim_deactivate_principal(tenant, &id) {
            Ok(()) => respond(StatusCode::NO_CONTENT, None),
            Err(e) => failure(&e),
        },
    }
}

/// Constant-time bearer check. `None` when SCIM is not configured, `Some(false)` on a bad token.
pub fn authorize(expected_hash: Option<&str>, headers: &HeaderMap) -> Option<bool> {
    let expected = expected_hash?;
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    Some(presented.is_some_and(|t| scim::verify_bearer(t, expected)))
}

fn content_type_ok(headers: &HeaderMap) -> bool {
    matches!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::trim),
        Some("application/scim+json" | "application/json")
    )
}

#[derive(Deserialize)]
pub struct Filter {
    filter: Option<String>,
}

fn id_ok(op_user: bool, id: &str) -> bool {
    if op_user {
        is_digest(id)
    } else {
        valid_id(id)
    }
}

async fn run(
    app: Arc<App>,
    method: Method,
    id: Option<String>,
    filter: Option<String>,
    user: bool,
    req: Request,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return problem(StatusCode::NOT_FOUND, "scim_unavailable", None);
    };
    match authorize(app.scim_token_sha256.as_deref(), req.headers()) {
        None => return problem(StatusCode::NOT_FOUND, "scim_unavailable", None),
        Some(false) => {
            let mut r = problem(StatusCode::UNAUTHORIZED, "unauthorized", None);
            r.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return r;
        }
        Some(true) => {}
    }
    if let Some(id) = &id {
        if !id_ok(user, id) {
            return problem(StatusCode::NOT_FOUND, "NOT_FOUND", None);
        }
    }
    let wants_body = matches!(method, Method::POST | Method::PUT | Method::PATCH);
    if wants_body && !content_type_ok(req.headers()) {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "scim_json_required",
            None,
        );
    }
    let op = match (user, &method, id) {
        (false, &Method::POST, None) => Op::GroupCreate,
        (false, &Method::GET, None) => Op::GroupList(filter),
        (false, &Method::GET, Some(i)) => Op::GroupGet(i),
        (false, &Method::PUT, Some(i)) => Op::GroupReplace(i),
        (false, &Method::PATCH, Some(i)) => Op::GroupPatch(i),
        (false, &Method::DELETE, Some(i)) => Op::GroupDelete(i),
        (true, &Method::POST, None) => Op::UserCreate,
        (true, &Method::GET, None) => Op::UserList(filter),
        (true, &Method::GET, Some(i)) => Op::UserGet(i),
        (true, &Method::PUT, Some(i)) => Op::UserReplace(i),
        (true, &Method::PATCH, Some(i)) => Op::UserPatch(i),
        (true, &Method::DELETE, Some(i)) => Op::UserDelete(i),
        _ => return problem(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", None),
    };
    let body = if wants_body {
        match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
            Ok(b) => b,
            Err(_) => return failure("SCIM_BODY_SIZE"),
        }
    } else {
        Default::default()
    };
    match tokio::task::spawn_blocking(move || dispatch(&scope, op, &body)).await {
        Ok(r) => r,
        Err(_) => problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable", None),
    }
}

pub async fn groups(
    State(app): State<Arc<App>>,
    method: Method,
    Query(f): Query<Filter>,
    req: Request,
) -> Response {
    run(app, method, None, f.filter, false, req).await
}

pub async fn group(
    State(app): State<Arc<App>>,
    method: Method,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    run(app, method, Some(id), None, false, req).await
}

pub async fn users(
    State(app): State<Arc<App>>,
    method: Method,
    Query(f): Query<Filter>,
    req: Request,
) -> Response {
    run(app, method, None, f.filter, true, req).await
}

pub async fn user(
    State(app): State<Arc<App>>,
    method: Method,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    run(app, method, Some(id), None, true, req).await
}

pub async fn service_provider_config(State(app): State<Arc<App>>, req: Request) -> Response {
    if app.organisation.is_none() {
        return problem(StatusCode::NOT_FOUND, "scim_unavailable", None);
    }
    match authorize(app.scim_token_sha256.as_deref(), req.headers()) {
        None => problem(StatusCode::NOT_FOUND, "scim_unavailable", None),
        Some(false) => problem(StatusCode::UNAUTHORIZED, "unauthorized", None),
        Some(true) => respond(
            StatusCode::OK,
            Some(json!({
                "schemas":[CONFIG],
                "patch":{"supported":true},
                "bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},
                "filter":{"supported":true,"maxResults":1},
                "changePassword":{"supported":false},
                "sort":{"supported":false},
                "etag":{"supported":false},
                "authenticationSchemes":[{"type":"oauthbearertoken","name":"Bearer token",
                    "description":"One static bearer token, held by the directory"}]
            })),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jani_store::dispatch::Role;
    use sha2::{Digest, Sha256};
    use std::{fs, time::SystemTime};

    const ISS: &str = "https://issuer.test";

    fn scope(tag: &str) -> (Scope, std::path::PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("jani-scim-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        (
            Scope::configure(&dir, "org-a", "risk", ISS, "jani").unwrap(),
            dir,
        )
    }

    async fn body_of(r: Response) -> Value {
        let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        }
    }

    fn token_hash(t: &str) -> String {
        format!("{:x}", Sha256::digest(t.as_bytes()))
    }

    #[test]
    fn bearer_is_required_and_scim_is_off_without_a_configured_hash() {
        let hash = token_hash("s3cret-token");
        let mut h = HeaderMap::new();
        assert_eq!(authorize(None, &h), None);
        assert_eq!(authorize(Some(&hash), &h), Some(false));
        h.insert(header::AUTHORIZATION, "Bearer wrong".parse().unwrap());
        assert_eq!(authorize(Some(&hash), &h), Some(false));
        h.insert(header::AUTHORIZATION, "Basic s3cret-token".parse().unwrap());
        assert_eq!(authorize(Some(&hash), &h), Some(false));
        h.insert(
            header::AUTHORIZATION,
            "Bearer s3cret-token".parse().unwrap(),
        );
        assert_eq!(authorize(Some(&hash), &h), Some(true));
        // A malformed configured hash never matches anything.
        assert_eq!(authorize(Some("s3cret-token"), &h), Some(false));
        assert!(valid_token_hash(&hash));
        assert!(!valid_token_hash(&hash.to_uppercase()));
        assert!(!valid_token_hash("abc"));
    }

    #[tokio::test]
    async fn group_push_binds_roles_and_user_deactivation_revokes_them() {
        let (scope, dir) = scope("flow");
        let boss = scope
            .open()
            .unwrap()
            .enroll_identity("org-a", "risk", (ISS, "jani", "boss"), Role::Manager)
            .unwrap();
        {
            let mut db = scope.open().unwrap();
            db.upsert_group(&boss, "org-a", "eng", "Engineering")
                .unwrap();
            db.bind_group(&boss, "org-a", "eng", "risk", Role::Operator)
                .unwrap();
        }
        let alice = principal_ref(ISS, "jani", "alice").unwrap();
        let push = json!({"schemas":[GROUP],"externalId":"eng","displayName":"Engineering",
            "members":[{"value":alice}]})
        .to_string();
        let r = dispatch(&scope, Op::GroupCreate, push.as_bytes());
        assert_eq!(r.status(), StatusCode::CREATED);
        assert_eq!(
            r.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/scim+json"
        );
        assert_eq!(
            scope
                .open()
                .unwrap()
                .membership_role(&alice, "org-a", "risk")
                .unwrap(),
            Some(Role::Operator)
        );
        // Read-back returns what was pushed.
        let got = body_of(dispatch(&scope, Op::GroupGet("eng".into()), b"")).await;
        assert_eq!(got["members"][0]["value"], alice);
        let listed = body_of(dispatch(
            &scope,
            Op::GroupList(Some("externalId eq \"eng\"".into())),
            b"",
        ))
        .await;
        assert_eq!(listed["totalResults"], 1);
        // Any other filter lists nothing, never everything.
        let none = body_of(dispatch(
            &scope,
            Op::GroupList(Some("displayName sw \"E\"".into())),
            b"",
        ))
        .await;
        assert_eq!(none["totalResults"], 0);
        // PUT must keep the group id.
        let r = dispatch(&scope, Op::GroupReplace("other".into()), push.as_bytes());
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        // Deactivation by SCIM id revokes the role and the tombstone is permanent.
        let r = dispatch(
            &scope,
            Op::UserPatch(alice.clone()),
            json!({"schemas":[
            "urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations":[{"op":"replace","path":"active","value":false}]})
            .to_string()
            .as_bytes(),
        );
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(r).await["active"], false);
        assert!(scope
            .open()
            .unwrap()
            .membership_role(&alice, "org-a", "risk")
            .unwrap()
            .is_none());
        // A push that still lists the deactivated person is refused loudly, not applied around them.
        let again = dispatch(&scope, Op::GroupReplace("eng".into()), push.as_bytes());
        assert_eq!(again.status(), StatusCode::CONFLICT);
        assert_eq!(body_of(again).await["detail"], "GROUP_MEMBER_OFFBOARDED");
        let cleaned = json!({"schemas":[GROUP],"externalId":"eng","displayName":"Engineering",
            "members":[]})
        .to_string();
        let fixed = dispatch(&scope, Op::GroupReplace("eng".into()), cleaned.as_bytes());
        assert_eq!(fixed.status(), StatusCode::OK);
        assert!(scope
            .open()
            .unwrap()
            .membership_role(&alice, "org-a", "risk")
            .unwrap()
            .is_none());
        // Re-activating grants nothing and the response says so.
        let user = json!({"schemas":[USER],"externalId":"alice","active":true}).to_string();
        let r = dispatch(&scope, Op::UserCreate, user.as_bytes());
        assert_eq!(r.status(), StatusCode::CREATED);
        let b = body_of(r).await;
        assert_eq!(b["id"], alice);
        assert_eq!(b["active"], false);
        // PATCH of a group, then DELETE.
        let bob = principal_ref(ISS, "jani", "bob").unwrap();
        let patch = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations":[{"op":"add","path":"members","value":[{"value":bob}]}]})
        .to_string();
        assert_eq!(
            dispatch(&scope, Op::GroupPatch("eng".into()), patch.as_bytes()).status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            scope
                .open()
                .unwrap()
                .membership_role(&bob, "org-a", "risk")
                .unwrap(),
            Some(Role::Operator)
        );
        assert_eq!(
            dispatch(&scope, Op::GroupDelete("eng".into()), b"").status(),
            StatusCode::NO_CONTENT
        );
        assert!(scope
            .open()
            .unwrap()
            .membership_role(&bob, "org-a", "risk")
            .unwrap()
            .is_none());
        assert_eq!(
            dispatch(&scope, Op::GroupDelete("eng".into()), b"").status(),
            StatusCode::NOT_FOUND
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn requests_cannot_widen_authority_or_name_a_tenant() {
        let (scope, dir) = scope("bounds");
        // A group with no binding grants no role, whoever is in it.
        let carol = principal_ref(ISS, "jani", "carol").unwrap();
        let push = json!({"schemas":[GROUP],"externalId":"all","displayName":"All",
            "members":[{"value":carol}]})
        .to_string();
        assert_eq!(
            dispatch(&scope, Op::GroupCreate, push.as_bytes()).status(),
            StatusCode::CREATED
        );
        assert!(scope
            .open()
            .unwrap()
            .membership_role(&carol, "org-a", "risk")
            .unwrap()
            .is_none());
        // A member that is not a principal reference is refused, not guessed at.
        let bad = json!({"schemas":[GROUP],"externalId":"all","displayName":"All",
            "members":[{"value":"carol@example.test"}]})
        .to_string();
        assert_eq!(
            dispatch(&scope, Op::GroupCreate, bad.as_bytes()).status(),
            StatusCode::BAD_REQUEST
        );
        // Unsupported PATCH paths are refused with 501 instead of being ignored.
        let odd = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations":[{"op":"replace","path":"externalId","value":"x"}]})
        .to_string();
        assert_eq!(
            dispatch(&scope, Op::GroupPatch("all".into()), odd.as_bytes()).status(),
            StatusCode::NOT_IMPLEMENTED
        );
        // Patching or deleting a group that does not exist is a 404.
        assert_eq!(
            dispatch(&scope, Op::GroupDelete("nope".into()), b"").status(),
            StatusCode::NOT_FOUND
        );
        // A User PUT whose externalId maps to a different principal than the path is refused.
        let user = json!({"schemas":[USER],"externalId":"dave"}).to_string();
        assert_eq!(
            dispatch(&scope, Op::UserReplace(carol.clone()), user.as_bytes()).status(),
            StatusCode::BAD_REQUEST
        );
        // Looking a user up by externalId yields the principal for this RP only.
        let dave = principal_ref(ISS, "jani", "dave").unwrap();
        let found = body_of(dispatch(
            &scope,
            Op::UserList(Some("externalId eq \"dave\"".into())),
            b"",
        ))
        .await;
        assert_eq!(found["Resources"][0]["id"], dave);
        let other_rp = principal_ref(ISS, "other-rp", "dave").unwrap();
        assert_ne!(dave, other_rp);
        // Users DELETE deactivates; GET reports it.
        assert_eq!(
            dispatch(&scope, Op::UserDelete(dave.clone()), b"").status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            body_of(dispatch(&scope, Op::UserGet(dave), b"")).await["active"],
            false
        );
        fs::remove_dir_all(dir).unwrap();
    }
}

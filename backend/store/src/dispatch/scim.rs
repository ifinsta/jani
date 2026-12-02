//! SCIM 2.0 (RFC 7643/7644) request parsing for directory-driven group membership.
//!
//! This module only parses and bounds untrusted JSON. It performs no I/O, grants nothing and never
//! reads an email, display name or role claim as identity. A user's identity is the IdP subject, taken
//! from the SCIM `externalId` and turned into a stable principal reference with
//! [`super::principal_ref`] by the configured connection. The service-provider `id` returned to the
//! directory is that principal reference, so group `members[].value` entries are exact 64-hex digests.
//!
//! Bearer authentication of the HTTP call is the caller's job; [`verify_bearer`] is the constant-time
//! comparison against a configured SHA-256 of the token so the token itself is never stored.
use super::{digest, id, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// Hard bounds on an untrusted request.
pub const MAX_BODY: usize = 256 * 1024;
pub const MAX_MEMBERS: usize = 1000;
const MAX_TEXT: usize = 256;

/// A SCIM Group as pushed by a directory. `members` are principal references (64 lowercase hex).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimGroup {
    pub group_id: String,
    pub display_name: String,
    pub members: Vec<String>,
}

/// One change from a Group PatchOp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupPatch {
    AddMembers(Vec<String>),
    RemoveMembers(Vec<String>),
    ReplaceMembers(Vec<String>),
    Rename(String),
}

/// A SCIM User reduced to what Jani may act on: the IdP subject and whether it is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimUser {
    pub external_id: String,
    pub active: bool,
}

fn body(raw: &[u8]) -> Result<Value> {
    if raw.is_empty() || raw.len() > MAX_BODY {
        return Err("SCIM_BODY_SIZE".into());
    }
    serde_json::from_slice(raw).map_err(|_| "SCIM_BODY_INVALID".to_string())
}

fn schemas_include(v: &Value, want: &str) -> Result<()> {
    let ok = v
        .get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|s| s.as_str() == Some(want)));
    if ok {
        Ok(())
    } else {
        Err("SCIM_SCHEMA_MISSING".into())
    }
}

fn text(v: &Value, what: &str) -> Result<String> {
    let s = v.as_str().ok_or_else(|| format!("SCIM_{what}_INVALID"))?;
    if s.is_empty() || s.len() > MAX_TEXT || s.chars().any(char::is_control) {
        return Err(format!("SCIM_{what}_INVALID"));
    }
    Ok(s.to_string())
}

fn members(v: &Value) -> Result<Vec<String>> {
    let arr = v.as_array().ok_or("SCIM_MEMBERS_INVALID")?;
    if arr.len() > MAX_MEMBERS {
        return Err("SCIM_MEMBERS_TOO_MANY".into());
    }
    let mut out = Vec::with_capacity(arr.len());
    for m in arr {
        let value = m
            .get("value")
            .and_then(Value::as_str)
            .ok_or("SCIM_MEMBERS_INVALID")?;
        if !digest(value) {
            return Err("SCIM_MEMBER_NOT_A_PRINCIPAL".into());
        }
        if !out.iter().any(|o| o == value) {
            out.push(value.to_string());
        }
    }
    Ok(out)
}

/// Parses a Group create or replace body. `group_id` is the directory's stable group id and must be a
/// plain identifier, so it can be used as a key and in logs.
pub fn parse_group(raw: &[u8]) -> Result<ScimGroup> {
    let v = body(raw)?;
    schemas_include(&v, GROUP_SCHEMA)?;
    let group_id = v
        .get("externalId")
        .or_else(|| v.get("id"))
        .ok_or("SCIM_GROUP_ID_MISSING")?;
    let group_id = text(group_id, "GROUP_ID")?;
    if !id(&group_id) {
        return Err("SCIM_GROUP_ID_INVALID".into());
    }
    let display_name = text(
        v.get("displayName").ok_or("SCIM_DISPLAY_NAME_MISSING")?,
        "DISPLAY_NAME",
    )?;
    let members = match v.get("members") {
        None | Some(Value::Null) => Vec::new(),
        Some(m) => members(m)?,
    };
    Ok(ScimGroup {
        group_id,
        display_name,
        members,
    })
}

/// Extracts the digest in `members[value eq "<digest>"]`.
fn member_filter(path: &str) -> Option<&str> {
    let inner = path
        .strip_prefix("members[value eq \"")?
        .strip_suffix("\"]")?;
    digest(inner).then_some(inner)
}

/// Parses a Group PatchOp. Only member add/remove/replace and displayName replace are supported;
/// anything else is refused rather than ignored.
pub fn parse_group_patch(raw: &[u8]) -> Result<Vec<GroupPatch>> {
    let v = body(raw)?;
    schemas_include(&v, PATCH_SCHEMA)?;
    let ops = v
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or("SCIM_PATCH_INVALID")?;
    if ops.is_empty() || ops.len() > 100 {
        return Err("SCIM_PATCH_INVALID".into());
    }
    let mut out = Vec::new();
    for op in ops {
        let name = op
            .get("op")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .ok_or("SCIM_PATCH_INVALID")?;
        let path = op.get("path").and_then(Value::as_str).unwrap_or("");
        let value = op.get("value");
        let change = match (name.as_str(), path) {
            ("add", "members") => {
                GroupPatch::AddMembers(members(value.ok_or("SCIM_PATCH_INVALID")?)?)
            }
            ("replace", "members") => {
                GroupPatch::ReplaceMembers(members(value.ok_or("SCIM_PATCH_INVALID")?)?)
            }
            ("remove", "members") => match value {
                Some(v) => GroupPatch::RemoveMembers(members(v)?),
                None => GroupPatch::ReplaceMembers(Vec::new()),
            },
            ("remove", p) if member_filter(p).is_some() => {
                GroupPatch::RemoveMembers(vec![member_filter(p).unwrap_or_default().to_string()])
            }
            ("replace", "displayName") => {
                GroupPatch::Rename(text(value.ok_or("SCIM_PATCH_INVALID")?, "DISPLAY_NAME")?)
            }
            _ => return Err("SCIM_PATCH_UNSUPPORTED".into()),
        };
        out.push(change);
    }
    Ok(out)
}

/// Parses a User create or replace body. Only `externalId` (the IdP subject) and `active` are read.
/// `userName`, emails and every other attribute are deliberately ignored: they are mutable and are not
/// identity.
pub fn parse_user(raw: &[u8]) -> Result<ScimUser> {
    let v = body(raw)?;
    schemas_include(&v, USER_SCHEMA)?;
    let external_id = text(
        v.get("externalId").ok_or("SCIM_EXTERNAL_ID_MISSING")?,
        "EXTERNAL_ID",
    )?;
    let active = match v.get("active") {
        None => true,
        Some(a) => a.as_bool().ok_or("SCIM_ACTIVE_INVALID")?,
    };
    Ok(ScimUser {
        external_id,
        active,
    })
}

/// Parses a User PatchOp into the new `active` value. A patch that touches anything else is refused.
pub fn parse_user_patch(raw: &[u8]) -> Result<bool> {
    let v = body(raw)?;
    schemas_include(&v, PATCH_SCHEMA)?;
    let ops = v
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or("SCIM_PATCH_INVALID")?;
    if ops.len() != 1 {
        return Err("SCIM_PATCH_UNSUPPORTED".into());
    }
    let op = &ops[0];
    let name = op
        .get("op")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    if name.as_deref() != Some("replace") {
        return Err("SCIM_PATCH_UNSUPPORTED".into());
    }
    let value = op.get("value").ok_or("SCIM_PATCH_INVALID")?;
    match op.get("path").and_then(Value::as_str) {
        Some("active") => value.as_bool().ok_or_else(|| "SCIM_ACTIVE_INVALID".into()),
        None => {
            let obj = value.as_object().ok_or("SCIM_PATCH_INVALID")?;
            if obj.len() != 1 {
                return Err("SCIM_PATCH_UNSUPPORTED".into());
            }
            obj.get("active")
                .and_then(Value::as_bool)
                .ok_or_else(|| "SCIM_PATCH_UNSUPPORTED".into())
        }
        Some(_) => Err("SCIM_PATCH_UNSUPPORTED".into()),
    }
}

/// Constant-time check of a presented bearer token against the configured lowercase-hex SHA-256 of
/// the expected token. The token itself is never stored. An empty or malformed expectation never
/// matches.
pub fn verify_bearer(presented: &str, expected_sha256_hex: &str) -> bool {
    if !digest(expected_sha256_hex) || presented.is_empty() || presented.len() > 512 {
        return false;
    }
    let got = format!("{:x}", Sha256::digest(presented.as_bytes()));
    let mut diff = 0u8;
    for (a, b) in got.bytes().zip(expected_sha256_hex.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn group_parses_and_dedupes_members() {
        let raw = format!(
            r#"{{"schemas":["{GROUP_SCHEMA}"],"externalId":"eng","displayName":"Engineering",
            "members":[{{"value":"{a}"}},{{"value":"{a}"}},{{"value":"{b}"}}]}}"#,
            a = d('a'),
            b = d('b')
        );
        let g = parse_group(raw.as_bytes()).unwrap();
        assert_eq!(g.group_id, "eng");
        assert_eq!(g.members, vec![d('a'), d('b')]);
    }

    #[test]
    fn group_refuses_bad_shapes() {
        let ok = |m: &str| {
            format!(
                r#"{{"schemas":["{GROUP_SCHEMA}"],"externalId":"eng","displayName":"E","members":{m}}}"#
            )
        };
        // member value must be a principal digest, not an email or free text
        assert!(parse_group(ok(r#"[{"value":"alice@example.com"}]"#).as_bytes()).is_err());
        assert!(parse_group(ok(r#"[{"value":"ABCD"}]"#).as_bytes()).is_err());
        assert!(parse_group(ok(r#"{"value":"x"}"#).as_bytes()).is_err());
        // wrong schema, missing id, hostile id, oversize
        assert!(parse_group(br#"{"schemas":["x"],"externalId":"e","displayName":"E"}"#).is_err());
        let no_id = format!(r#"{{"schemas":["{GROUP_SCHEMA}"],"displayName":"E"}}"#);
        assert!(parse_group(no_id.as_bytes()).is_err());
        let bad_id =
            format!(r#"{{"schemas":["{GROUP_SCHEMA}"],"externalId":"a/b","displayName":"E"}}"#);
        assert!(parse_group(bad_id.as_bytes()).is_err());
        assert!(parse_group(&vec![b' '; MAX_BODY + 1]).is_err());
        assert!(parse_group(b"").is_err());
        assert!(parse_group(b"not json").is_err());
    }

    #[test]
    fn too_many_members_refused() {
        let items: Vec<String> = (0..=MAX_MEMBERS)
            .map(|i| format!(r#"{{"value":"{:064x}"}}"#, i))
            .collect();
        let raw = format!(
            r#"{{"schemas":["{GROUP_SCHEMA}"],"externalId":"eng","displayName":"E","members":[{}]}}"#,
            items.join(",")
        );
        assert_eq!(
            parse_group(raw.as_bytes()).unwrap_err(),
            "SCIM_MEMBERS_TOO_MANY"
        );
    }

    #[test]
    fn group_patch_forms() {
        let raw = format!(
            r#"{{"schemas":["{PATCH_SCHEMA}"],"Operations":[
              {{"op":"Add","path":"members","value":[{{"value":"{a}"}}]}},
              {{"op":"remove","path":"members[value eq \"{b}\"]"}},
              {{"op":"replace","path":"displayName","value":"New"}},
              {{"op":"remove","path":"members"}}]}}"#,
            a = d('a'),
            b = d('b')
        );
        assert_eq!(
            parse_group_patch(raw.as_bytes()).unwrap(),
            vec![
                GroupPatch::AddMembers(vec![d('a')]),
                GroupPatch::RemoveMembers(vec![d('b')]),
                GroupPatch::Rename("New".into()),
                GroupPatch::ReplaceMembers(vec![]),
            ]
        );
    }

    #[test]
    fn group_patch_refuses_what_it_does_not_understand() {
        let p = |ops: &str| format!(r#"{{"schemas":["{PATCH_SCHEMA}"],"Operations":{ops}}}"#);
        for ops in [
            r#"[]"#,
            r#"[{"op":"add","path":"roles","value":[{"value":"manager"}]}]"#,
            r#"[{"op":"add","path":"members[value eq \"x\"]","value":[]}]"#,
            r#"[{"op":"move","path":"members"}]"#,
            r#"[{"op":"add","value":[{"value":"x"}]}]"#,
        ] {
            assert!(parse_group_patch(p(ops).as_bytes()).is_err(), "{ops}");
        }
    }

    #[test]
    fn user_reads_only_subject_and_active() {
        let raw = format!(
            r#"{{"schemas":["{USER_SCHEMA}"],"externalId":"sub-1","userName":"admin@evil.test",
            "emails":[{{"value":"admin@evil.test"}}],"roles":[{{"value":"manager"}}],"active":false}}"#
        );
        let u = parse_user(raw.as_bytes()).unwrap();
        assert_eq!(
            u,
            ScimUser {
                external_id: "sub-1".into(),
                active: false
            }
        );
        let no_ext = format!(r#"{{"schemas":["{USER_SCHEMA}"],"userName":"a@b.c"}}"#);
        assert!(parse_user(no_ext.as_bytes()).is_err());
        let bad_active =
            format!(r#"{{"schemas":["{USER_SCHEMA}"],"externalId":"s","active":"no"}}"#);
        assert!(parse_user(bad_active.as_bytes()).is_err());
    }

    #[test]
    fn user_patch_is_active_only() {
        let p = |op: &str| format!(r#"{{"schemas":["{PATCH_SCHEMA}"],"Operations":[{op}]}}"#);
        assert!(!parse_user_patch(
            p(r#"{"op":"replace","path":"active","value":false}"#).as_bytes()
        )
        .unwrap());
        assert!(
            parse_user_patch(p(r#"{"op":"Replace","value":{"active":true}}"#).as_bytes()).unwrap()
        );
        for bad in [
            r#"{"op":"replace","path":"userName","value":"x"}"#,
            r#"{"op":"add","path":"active","value":false}"#,
            r#"{"op":"replace","value":{"active":false,"roles":["manager"]}}"#,
            r#"{"op":"replace","path":"active","value":"false"}"#,
        ] {
            assert!(parse_user_patch(p(bad).as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn bearer_comparison() {
        let token = "s3cret-token";
        let hash = format!("{:x}", Sha256::digest(token.as_bytes()));
        assert!(verify_bearer(token, &hash));
        assert!(!verify_bearer("s3cret-token ", &hash));
        assert!(!verify_bearer("", &hash));
        assert!(!verify_bearer(token, ""));
        assert!(!verify_bearer(token, &"0".repeat(64)));
        assert!(!verify_bearer(token, &hash.to_uppercase()));
    }
}

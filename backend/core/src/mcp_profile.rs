//! The restricted, read-only MCP work profile.
//!
//! One definition is shared by the operator-pinned work contract (server) and by mission templates
//! (core), so a template can never describe a scope the runtime would refuse, and the runtime's rules
//! cannot drift from what a template was reviewed against.
use crate::types::{valid_id, AcceptanceCheck};
use std::collections::BTreeSet;

pub const MAX_CAPABILITIES: usize = 128;
pub const MAX_CHECKS: usize = 32;

/// Exact capabilities and independently checkable acceptance. No wildcard, no resource-only grant,
/// no command, no write, and every acceptance check must be covered by a granted capability.
pub fn validate_scope(
    capabilities: &[String],
    checks: &[AcceptanceCheck],
) -> Result<(), &'static str> {
    if capabilities.is_empty()
        || capabilities.len() > MAX_CAPABILITIES
        || checks.is_empty()
        || checks.len() > MAX_CHECKS
    {
        return Err("MCP_WORK_BOUNDS_REQUIRED");
    }
    let mut granted = BTreeSet::new();
    for cap in capabilities {
        if cap.len() > 512
            || !cap.starts_with("mcp.")
            || !cap.contains(":mcp:")
            || cap.contains(['*', '?', '[', ']'])
            || cap.chars().any(char::is_control)
            || !granted.insert(cap.as_str())
        {
            return Err("MCP_WORK_EXACT_CAPABILITY_REQUIRED");
        }
    }
    let mut ids = BTreeSet::new();
    for check in checks {
        let action = check
            .pattern
            .as_deref()
            .ok_or("MCP_WORK_ACCEPTANCE_ACTION_REQUIRED")?;
        let resource = check
            .path
            .as_deref()
            .ok_or("MCP_WORK_ACCEPTANCE_RESOURCE_REQUIRED")?;
        if check.kind != "mcp_verified_read"
            || !valid_id(&check.id, 64)
            || !ids.insert(&check.id)
            || !check.argv.is_empty()
            || check.limit.is_some()
            || check.timeout_secs.is_some()
            || !action.starts_with("mcp.")
            || action == "mcp.tools.list"
            || !resource.starts_with("mcp:")
            || !granted.contains(format!("{action}:{resource}").as_str())
        {
            return Err("MCP_WORK_ACCEPTANCE_UNSUPPORTED");
        }
    }
    Ok(())
}

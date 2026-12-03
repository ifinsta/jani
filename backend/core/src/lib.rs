//! Jani's trusted shared kernel.
//! The kernel has no dependency on the model loop, plugins, server or coordinator.
//! The domain contracts are generated from repository-root contract/ by build.rs.

pub mod approvals;
pub mod assignment;
pub mod authority;
pub mod budget;
pub mod config;
pub mod contract;
pub mod crypto;
pub mod data;
pub mod env;
pub mod evidence;
pub mod identity;
pub mod journal;
pub mod kill;
pub mod mcp_assignment;
pub mod mcp_profile;
pub mod mcp_servers;
pub mod mission_completion;
pub mod mission_run;
pub mod mission_template;
pub mod net;
pub mod permissions;
pub mod plugin_access;
pub mod plugin_catalog;
pub mod policy;
pub mod policy_scope;
pub mod process;
pub mod recovery;
pub mod schema;
pub mod settings;
pub mod tools;
pub mod types;
pub mod web;

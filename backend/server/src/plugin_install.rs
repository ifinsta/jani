//! Installing, removing and limiting plugins from the workspace.
//!
//! This is the one place a person can add executable code to a Jani server, so it
//! is strict. The catalog must be signed by a publisher the operator already
//! trusts (`--plugin-key`); every plugin in it carries its own signature, checked by
//! the same code that checks a plugin put on the server by hand; the artifact must
//! match the sha256 the signed manifest pins; the exact version the person
//! reviewed is the one installed; and the decision is written to the audit journal
//! before any file changes. A governed run (enterprise mode, signed policy,
//! identity or contract) installs and removes nothing from here: its plugin set
//! comes from signed deployment. Turning a plugin off narrows and is always allowed.

use crate::config::{Config, JResult};
use crate::identity::VerifiedIdentity;
use crate::journal::{self, decision, reason, EventInput, Journal};
use crate::plugin_access::{self, Change};
use crate::plugin_catalog::{self as catalog, CatalogArtifact, PluginCatalog};
use crate::plugins::PluginRegistry;
use crate::types::{sha256_hex, Classification, PluginManifest};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_CATALOG_BYTES: u64 = 4 * 1024 * 1024;

/// Who is acting, and where the journal is, so an action can be recorded from any
/// thread without borrowing a session.
#[derive(Clone)]
pub struct PluginAdmin {
    state_dir: PathBuf,
    anchor: Option<PathBuf>,
    tenant: String,
    principal: String,
}

impl PluginAdmin {
    pub fn new(cfg: &Config, identity: &VerifiedIdentity) -> Self {
        Self {
            state_dir: cfg.state_dir.clone(),
            anchor: cfg.audit_anchor.clone(),
            tenant: identity.tenant.clone(),
            principal: identity.principal.clone(),
        }
    }

    pub fn principal(&self) -> &str {
        &self.principal
    }

    fn record(&self, what: &str, outcome: &str, reason_code: &str) -> JResult<()> {
        let not_made = |error: String| {
            format!("this was not recorded in the audit journal, so it was not done: {error}")
        };
        let mut journal =
            Journal::open_with_anchor(&self.state_dir, self.anchor.as_deref()).map_err(not_made)?;
        journal
            .record(EventInput {
                tenant_id: &self.tenant,
                task_id: "plugins",
                run_id: "workspace",
                invocation_id: "plugin-admin",
                actor_id: &self.principal,
                worker_id: &self.principal,
                action: crate::tools::action::PLUGIN_ADMIN,
                resource_digest: &sha256_hex(what.as_bytes()),
                decision: outcome,
                reason_code,
                policy_revision: journal::RUNTIME_REVISION,
                approval_id: None,
                sandbox_receipt_id: None,
                data_classification: Classification::Internal,
            })
            .map(|_| ())
            .map_err(not_made)
    }

    /// Change who may use a plugin. The change is journaled first; if the journal
    /// cannot be written, nothing changes.
    pub fn set_access(&self, plugin_id: &str, change: &Change) -> JResult<plugin_access::Rule> {
        let what = format!(
            "access\u{0}{plugin_id}\u{0}{}\u{0}{}",
            change.name(),
            change.subject().map(|w| w.label()).unwrap_or_default()
        );
        self.record(&what, decision::ALLOWED, reason::PLUGIN_ACCESS_CHANGED)?;
        plugin_access::update(&self.state_dir, plugin_id, change, &self.principal)
    }
}

/// Where the catalog lives.
enum Source {
    File(PathBuf),
    Url(String),
}

fn parse_source(cfg: &Config) -> JResult<Source> {
    let raw = cfg
        .plugin_catalog
        .as_deref()
        .ok_or("no plugin catalog is configured; start Jani with --plugin-catalog")?
        .trim();
    if raw.contains("://") {
        if raw.chars().any(|c| c.is_whitespace() || c.is_control())
            || raw.contains(['?', '#', '\\'])
        {
            return Err(
                "the plugin catalog URL must not contain spaces, a query or a fragment".into(),
            );
        }
        let (scheme, rest) = raw.split_once("://").unwrap_or_default();
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return Err(
                "the plugin catalog URL needs a host and must not embed credentials".into(),
            );
        }
        match scheme.to_ascii_lowercase().as_str() {
            "https" => {}
            "http" if crate::net::is_loopback_authority(authority) && cfg.allow_insecure_local_update => {}
            "http" => {
                return Err("plain-http plugin catalogs are allowed only on localhost, with --allow-insecure-local-update".into())
            }
            _ => return Err("the plugin catalog must be an https URL or a file".into()),
        }
        if !rest.contains('/') {
            return Err("the plugin catalog URL must name the catalog file".into());
        }
        return Ok(Source::Url(raw.to_string()));
    }
    let path = PathBuf::from(raw);
    Ok(Source::File(if path.is_relative() {
        cfg.root.join(path)
    } else {
        path
    }))
}

fn read_limited(mut reader: impl Read, max: u64, what: &str) -> JResult<Vec<u8>> {
    let mut body = Vec::new();
    reader
        .by_ref()
        .take(max.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    if body.len() as u64 > max {
        return Err(format!("{what} is larger than {max} bytes"));
    }
    Ok(body)
}

fn http_get(url: &str, max: u64) -> JResult<Vec<u8>> {
    let client = crate::http::client_builder()
        .timeout(crate::http::REQUEST_TIMEOUT)
        .user_agent(concat!("jani-plugins/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;
    let response = client
        .get(url)
        .send()
        .map_err(|e| format!("cannot reach the plugin catalog at {url}: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("{url} answered HTTP {}", response.status()));
    }
    if response.content_length().is_some_and(|n| n > max) {
        return Err(format!("{url} is larger than {max} bytes"));
    }
    read_limited(response, max, url)
}

impl Source {
    fn catalog_bytes(&self) -> JResult<Vec<u8>> {
        match self {
            Self::File(path) => {
                let file = fs::File::open(path).map_err(|e| {
                    format!("cannot open the plugin catalog {}: {e}", path.display())
                })?;
                read_limited(file, MAX_CATALOG_BYTES, "the plugin catalog")
            }
            Self::Url(url) => http_get(url, MAX_CATALOG_BYTES),
        }
    }

    fn artifact_bytes(&self, relative: &str) -> JResult<Vec<u8>> {
        if !catalog::safe_relative(relative) {
            return Err(format!("'{relative}' is not a safe artifact path"));
        }
        match self {
            Self::File(path) => {
                let base = path
                    .parent()
                    .ok_or("the plugin catalog has no folder")?
                    .canonicalize()
                    .map_err(|e| format!("cannot resolve the catalog folder: {e}"))?;
                let joined = base.join(relative);
                let meta = fs::symlink_metadata(&joined)
                    .map_err(|e| format!("cannot find the artifact {}: {e}", joined.display()))?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err("a catalog artifact must be a regular file, not a link".into());
                }
                let real = joined.canonicalize().map_err(|e| e.to_string())?;
                if !real.starts_with(&base) {
                    return Err("a catalog artifact must stay inside the catalog folder".into());
                }
                read_limited(
                    fs::File::open(real).map_err(|e| e.to_string())?,
                    catalog::MAX_ARTIFACT_BYTES,
                    "the artifact",
                )
            }
            Self::Url(url) => {
                let base = url.rsplit_once('/').map(|(base, _)| base).unwrap_or(url);
                http_get(&format!("{base}/{relative}"), catalog::MAX_ARTIFACT_BYTES)
            }
        }
    }
}

/// One plugin in the catalog, checked.
pub struct Entry {
    pub manifest: PluginManifest,
    pub summary: String,
    pub artifact: Option<CatalogArtifact>,
    pub digest: String,
    /// Why it cannot be installed, in words; `None` when it can.
    pub problem: Option<String>,
}

pub struct Listing {
    pub name: String,
    pub generated_at: String,
    pub entries: Vec<Entry>,
}

fn check_entry(cfg: &Config, entry: &catalog::CatalogEntry) -> Result<String, String> {
    let manifest = &entry.manifest;
    if manifest.api_version != "plugins.jani.dev/v1alpha1" {
        return Err("it uses a plugin format this version of Jani does not support".into());
    }
    let id = &manifest.metadata.id;
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        || id.starts_with('.')
    {
        return Err("its id is not a safe name".into());
    }
    let digest = manifest.verify_signed(&cfg.plugin_keys, &cfg.revoked_keys)?;
    manifest.validate_ui()?;
    match manifest.spec.runtime.runtime_type.as_str() {
        "sidecar" => {
            let pinned = manifest
                .spec
                .runtime
                .artifact_sha256
                .as_deref()
                .ok_or("its signed manifest does not pin the artifact's sha256")?;
            let artifact = entry
                .artifact
                .as_ref()
                .ok_or("the catalog does not say where its artifact is")?;
            if !catalog::safe_relative(&artifact.path)
                || !catalog::safe_relative(&manifest.spec.runtime.artifact)
            {
                return Err("its artifact path is not safe".into());
            }
            if artifact.sha256 != pinned {
                return Err(
                    "the catalog's artifact digest differs from the one its signed manifest pins"
                        .into(),
                );
            }
            if artifact.bytes == 0 || artifact.bytes > catalog::MAX_ARTIFACT_BYTES {
                return Err("its artifact size is not acceptable".into());
            }
        }
        "builtin" | "wasm" => {}
        other => return Err(format!("it asks for the unsupported runtime '{other}'")),
    }
    Ok(digest)
}

/// Fetch the catalog, check its signature, and check every entry. A catalog that
/// fails its own signature is refused whole; one bad entry only marks that entry.
pub fn list(cfg: &Config) -> JResult<Listing> {
    let source = parse_source(cfg)?;
    let parsed = PluginCatalog::parse(&source.catalog_bytes()?)?;
    parsed.verify(&cfg.plugin_keys, &cfg.revoked_keys)?;
    let entries = parsed
        .entries
        .into_iter()
        .map(|entry| {
            let (digest, problem) = match check_entry(cfg, &entry) {
                Ok(digest) => (digest, None),
                Err(problem) => (entry.manifest.computed_digest(), Some(problem)),
            };
            Entry {
                manifest: entry.manifest,
                summary: entry.summary,
                artifact: entry.artifact,
                digest,
                problem,
            }
        })
        .collect();
    Ok(Listing {
        name: parsed.metadata.name,
        generated_at: parsed.metadata.generated_at,
        entries,
    })
}

/// Numeric where it can be, so 1.10.0 is newer than 1.9.0.
pub fn version_cmp(a: &str, b: &str) -> Ordering {
    let parts = |v: &str| {
        v.split(['.', '-', '+'])
            .map(|p| p.parse::<u64>().map_err(|_| p.to_string()))
            .collect::<Vec<_>>()
    };
    let (a, b) = (parts(a), parts(b));
    for (x, y) in a.iter().zip(b.iter()) {
        let order = match (x, y) {
            (Ok(x), Ok(y)) => x.cmp(y),
            (Err(x), Err(y)) => x.cmp(y),
            (Ok(_), Err(_)) => Ordering::Greater,
            (Err(_), Ok(_)) => Ordering::Less,
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}

fn caps(manifest: &PluginManifest) -> Vec<Value> {
    manifest
        .spec
        .capabilities
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "version": c.version,
                "effect": c.effect,
                "riskTier": c.risk_tier,
                "approvalClass": c.approval_class,
                "resources": c.resources,
            })
        })
        .collect()
}

/// The catalog as the page and the terminal show it: everything a person should
/// read before saying yes, and whether it is installed already.
pub fn listing_json(cfg: &Config, listing: &Listing) -> Value {
    let installed = PluginRegistry::load(cfg).unwrap_or_default();
    let entries = listing
        .entries
        .iter()
        .map(|entry| {
            let m = &entry.manifest;
            let have = installed.plugins.get(&m.metadata.id);
            let state = match have {
                None => "available",
                Some(plugin) => match version_cmp(&m.metadata.version, &plugin.manifest.metadata.version) {
                    Ordering::Greater => "update",
                    Ordering::Equal if plugin.digest == entry.digest => "installed",
                    Ordering::Equal => "changed",
                    Ordering::Less => "older",
                },
            };
            let permissions = m.spec.requested_permissions.clone().unwrap_or(crate::types::RequestedPermissions {
                network_services: vec![],
                secrets: vec![],
                data_purposes: vec![],
                fs_access: String::new(),
            });
            json!({
                "id": m.metadata.id,
                "name": m.metadata.name,
                "version": m.metadata.version,
                "publisher": m.metadata.publisher,
                "summary": entry.summary,
                "kind": m.spec.kind,
                "runtime": m.spec.runtime.runtime_type,
                "digest": entry.digest,
                "signatureKey": m.integrity.as_ref().map(|i| i.key_id.clone()),
                "artifactBytes": entry.artifact.as_ref().map(|a| a.bytes),
                "capabilities": caps(m),
                "permissions": {
                    "networkServices": permissions.network_services,
                    "secrets": permissions.secrets,
                    "dataPurposes": permissions.data_purposes,
                    "fsAccess": permissions.fs_access,
                },
                "commands": m.spec.ui.as_ref().map(|ui| ui.commands.iter().map(|c| c.title.clone()).collect::<Vec<_>>()).unwrap_or_default(),
                "panels": m.spec.ui.as_ref().map(|ui| ui.panels.iter().map(|p| p.title.clone()).collect::<Vec<_>>()).unwrap_or_default(),
                "state": state,
                "installedVersion": have.map(|p| p.manifest.metadata.version.clone()),
                "problem": entry.problem,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "name": listing.name,
        "generatedAt": listing.generated_at,
        "entries": entries,
        "canInstall": can_change_plugins(cfg).is_ok(),
        "cannotInstallBecause": can_change_plugins(cfg).err(),
    })
}

/// Adding or removing a plugin is for a local, operator-run workspace.
pub fn can_change_plugins(cfg: &Config) -> JResult<()> {
    if cfg.governed() {
        return Err("This is a governed run (enterprise mode, a signed policy, identity or contract), so its plugins come from signed deployment. Add or remove them on the server.".into());
    }
    if cfg.plugin_catalog.is_none() {
        return Err("No plugin catalog is configured. Start Jani with --plugin-catalog and a --plugin-key for each publisher you trust.".into());
    }
    if cfg.plugin_dir.is_none() {
        return Err("No plugin folder is configured.".into());
    }
    Ok(())
}

struct Restore {
    path: PathBuf,
    previous: Option<Vec<u8>>,
}

fn write_atomic(path: &Path, bytes: &[u8]) -> JResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let temp = path.with_extension(format!("tmp-{}", crate::process::unique_id()));
    fs::write(&temp, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    #[cfg(unix)]
    if path.extension().is_none_or(|e| e != "json") {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o700));
    }
    fs::rename(&temp, path).map_err(|e| {
        let _ = fs::remove_file(&temp);
        format!("cannot place {}: {e}", path.display())
    })
}

fn rollback(restores: &[Restore]) {
    for restore in restores.iter().rev() {
        match &restore.previous {
            Some(bytes) => {
                let _ = fs::write(&restore.path, bytes);
            }
            None => {
                let _ = fs::remove_file(&restore.path);
            }
        }
    }
}

/// Install the catalog's version of `id`, but only if it is exactly the one
/// (`digest`) the person was shown. New plugins start off; an upgrade keeps the
/// rules the plugin already had.
pub fn install(cfg: &Config, admin: &PluginAdmin, id: &str, digest: &str) -> JResult<Value> {
    can_change_plugins(cfg)?;
    let dir = cfg
        .plugin_dir
        .as_ref()
        .ok_or("No plugin folder is configured.")?;
    let source = parse_source(cfg)?;
    let listing = list(cfg)?;
    let entry = listing
        .entries
        .iter()
        .find(|e| e.manifest.metadata.id == id)
        .ok_or_else(|| format!("the catalog has no plugin '{id}'"))?;
    if let Some(problem) = &entry.problem {
        return Err(format!("{id} cannot be installed: {problem}"));
    }
    if entry.digest != digest {
        return Err("The catalog changed since you reviewed this plugin. Look at it again before installing.".into());
    }
    let existing =
        PluginRegistry::load(cfg).map_err(|e| format!("the plugin folder has a problem: {e}"))?;
    let manifest_path = dir.join(format!("{id}.json"));
    let mut upgraded = false;
    if let Some(have) = existing.plugins.get(id) {
        if have.source != manifest_path {
            return Err(format!("{id} was added on the server by hand. Remove it there before installing it from the catalog."));
        }
        if version_cmp(
            &entry.manifest.metadata.version,
            &have.manifest.metadata.version,
        ) == Ordering::Less
        {
            return Err(format!(
                "{id} {} is older than the {} that is installed. Jani does not install an older version.",
                entry.manifest.metadata.version, have.manifest.metadata.version
            ));
        }
        upgraded = true;
    }
    let artifact_target = if entry.manifest.spec.runtime.runtime_type == "sidecar" {
        let rel = entry.manifest.spec.runtime.artifact.trim();
        let target = dir.join(rel);
        let held_by_other = existing.plugins.values().any(|p| {
            p.manifest.metadata.id != id
                && p.artifact_path.as_ref().is_some_and(|a| a.ends_with(rel))
        });
        if held_by_other || (target.exists() && !upgraded) {
            return Err(format!(
                "{id} would overwrite a file another plugin uses ({rel})."
            ));
        }
        Some((target, rel.to_string()))
    } else {
        None
    };
    // Everything the person approved is fetched and checked before anything is written.
    let artifact_bytes = match (&artifact_target, &entry.artifact) {
        (Some(_), Some(artifact)) => {
            let bytes = source.artifact_bytes(&artifact.path)?;
            if bytes.len() as u64 != artifact.bytes || sha256_hex(&bytes) != artifact.sha256 {
                return Err("The downloaded artifact does not match the digest the signed manifest pins. Nothing was installed.".into());
            }
            Some(bytes)
        }
        _ => None,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&entry.manifest).map_err(|e| e.to_string())?;

    admin.record(
        &format!(
            "install\u{0}{id}\u{0}{}\u{0}{digest}",
            entry.manifest.metadata.version
        ),
        decision::ALLOWED,
        reason::PLUGIN_INSTALLED,
    )?;

    let mut restores = Vec::new();
    let mut put = |path: PathBuf, bytes: &[u8]| -> JResult<()> {
        restores.push(Restore {
            previous: fs::read(&path).ok(),
            path: path.clone(),
        });
        write_atomic(&path, bytes)
    };
    let result = (|| -> JResult<()> {
        if !upgraded {
            // Off before it exists, so there is no moment it is visible and on.
            plugin_access::update(&cfg.state_dir, id, &Change::Disable, admin.principal())?;
        }
        if let (Some((target, _)), Some(bytes)) = (&artifact_target, &artifact_bytes) {
            put(target.clone(), bytes)?;
        }
        put(manifest_path.clone(), &manifest_bytes)?;
        let check = PluginRegistry::load(cfg)?;
        match check.plugins.get(id) {
            Some(plugin) if plugin.digest == digest => Ok(()),
            _ => Err("the installed plugin did not verify when Jani loaded it back".into()),
        }
    })();
    if let Err(error) = result {
        rollback(&restores);
        if !upgraded {
            let _ = plugin_access::forget(&cfg.state_dir, id);
        }
        let _ = admin.record(
            &format!("install-failed\u{0}{id}\u{0}{digest}"),
            decision::FAILED,
            reason::PLUGIN_INSTALL_FAILED,
        );
        return Err(format!("{id} was not installed: {error}"));
    }
    Ok(json!({
        "id": id,
        "version": entry.manifest.metadata.version,
        "digest": digest,
        "upgraded": upgraded,
        "enabled": upgraded && plugin_access::load(&cfg.state_dir).map(|f| f.rule(id).enabled).unwrap_or(false),
    }))
}

/// Remove a plugin Jani installed. One an administrator placed on the server by
/// hand is theirs to remove there.
pub fn uninstall(cfg: &Config, admin: &PluginAdmin, id: &str) -> JResult<Value> {
    can_change_plugins(cfg)?;
    let dir = cfg
        .plugin_dir
        .as_ref()
        .ok_or("No plugin folder is configured.")?;
    let existing =
        PluginRegistry::load(cfg).map_err(|e| format!("the plugin folder has a problem: {e}"))?;
    let plugin = existing
        .plugins
        .get(id)
        .ok_or_else(|| format!("'{id}' is not installed"))?;
    if plugin.source != dir.join(format!("{id}.json")) || *dir != cfg.state_dir.join("plugins") {
        return Err(format!(
            "{id} was added on the server by hand. Remove it there."
        ));
    }
    let shared = existing.plugins.values().any(|other| {
        other.manifest.metadata.id != id
            && other.artifact_path.is_some()
            && other.artifact_path == plugin.artifact_path
    });
    admin.record(
        &format!("remove\u{0}{id}"),
        decision::ALLOWED,
        reason::PLUGIN_REMOVED,
    )?;
    fs::remove_file(&plugin.source).map_err(|e| format!("cannot remove {id}: {e}"))?;
    if let (Some(artifact), false) = (&plugin.artifact_path, shared) {
        let _ = fs::remove_file(artifact);
    }
    let _ = plugin_access::forget(&cfg.state_dir, id);
    Ok(json!({"id": id, "removed": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number_not_text() {
        assert_eq!(version_cmp("1.10.0", "1.9.0"), Ordering::Greater);
        assert_eq!(version_cmp("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(version_cmp("1.0", "1.0.1"), Ordering::Less);
        assert_eq!(version_cmp("2.0.0", "10.0.0"), Ordering::Less);
        assert_eq!(version_cmp("1.0.0", "1.0.0-beta"), Ordering::Less);
    }
}

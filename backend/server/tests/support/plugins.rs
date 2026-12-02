#![allow(dead_code)] // each test binary uses a different part of this module

//! Fixtures for plugin catalog tests: signed manifests, a sidecar artifact whose
//! bytes the manifest pins, and a signed catalog laid out the way an operator
//! would publish one (`catalog.json` next to its artifacts).

use jani_core::crypto::{public_key_hex, sign_hex};
use jani_core::plugin_catalog::{
    CatalogArtifact, CatalogEntry, CatalogMetadata, PluginCatalog, API_VERSION, KIND,
};
use jani_core::types::{
    sha256_hex, CapabilityDescriptor, Effect, PanelColumn, PanelView, PluginArgument,
    PluginCommand, PluginIntegrity, PluginKind, PluginManifest, PluginMetadata, PluginPanel,
    PluginRuntime, PluginSpec, PluginUi, RiskTier,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

/// The publisher's signing key. Tests trust it as `acme`.
pub const SECRET: &str = "0101010101010101010101010101010101010101010101010101010101010101";
/// A key nobody configured.
pub const STRANGER: &str = "0202020202020202020202020202020202020202020202020202020202020202";
pub const KEY_ID: &str = "acme";

pub fn trusted_key() -> String {
    format!("{KEY_ID}:{}", public_key_hex(SECRET).unwrap())
}

pub fn stranger_key() -> String {
    format!("{KEY_ID}:{}", public_key_hex(STRANGER).unwrap())
}

/// What a catalog entry is built from. Public fields so a test can bend one.
#[derive(Clone)]
pub struct Plugin {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    pub artifact_name: String,
    pub artifact_bytes: Vec<u8>,
    pub ui: Option<PluginUi>,
    pub capabilities: Vec<CapabilityDescriptor>,
    pub secret: String,
}

pub fn capability(name: &str, effect: Effect, risk: RiskTier) -> CapabilityDescriptor {
    CapabilityDescriptor {
        name: name.into(),
        version: 1,
        effect,
        risk_tier: risk,
        approval_class: None,
        idempotency: None,
        input_schema: Some(json!({
            "type": "object",
            "properties": {"query": {"type": "string"}},
        })),
        output_schema: None,
        resources: vec![],
        data_classes: vec![],
    }
}

/// A notes plugin: a read capability with a command and a panel on it, and a
/// write capability that has no workspace surface.
pub fn notes_ui() -> PluginUi {
    PluginUi {
        commands: vec![PluginCommand {
            name: "find-notes".into(),
            title: "Find notes".into(),
            description: "Search the notes.".into(),
            capability: "notes.list".into(),
            arguments: vec![PluginArgument {
                name: "query".into(),
                label: "Search for".into(),
                required: false,
            }],
            fixed: None,
            view: Some(PanelView::List {
                path: "/notes".into(),
                title_key: "title".into(),
                detail_key: Some("body".into()),
            }),
        }],
        panels: vec![PluginPanel {
            id: "recent".into(),
            title: "Recent notes".into(),
            description: "The latest notes.".into(),
            capability: "notes.list".into(),
            arguments: Some(json!({"query": ""})),
            view: PanelView::Table {
                path: "/notes".into(),
                columns: vec![
                    PanelColumn {
                        key: "title".into(),
                        label: "Title".into(),
                    },
                    PanelColumn {
                        key: "body".into(),
                        label: "Body".into(),
                    },
                ],
            },
        }],
    }
}

impl Plugin {
    pub fn notes(version: &str) -> Self {
        Plugin {
            id: "com.acme.notes".into(),
            name: "Acme Notes".into(),
            version: version.into(),
            summary: "Search team notes.".into(),
            artifact_name: "bin/notes".into(),
            artifact_bytes: format!("#!/bin/sh\n# notes {version}\nexit 0\n").into_bytes(),
            ui: Some(notes_ui()),
            capabilities: vec![
                capability("notes.list", Effect::Read, RiskTier::R1),
                capability("notes.add", Effect::ExternalWrite, RiskTier::R2),
            ],
            secret: SECRET.into(),
        }
    }

    /// A second plugin with no workspace surface, so tests can tell them apart.
    pub fn plain(id: &str, version: &str) -> Self {
        Plugin {
            id: id.into(),
            name: "Plain".into(),
            version: version.into(),
            summary: "Does one thing.".into(),
            artifact_name: format!("bin/{id}"),
            artifact_bytes: format!("#!/bin/sh\n# {id} {version}\nexit 0\n").into_bytes(),
            ui: None,
            capabilities: vec![capability("things.list", Effect::Read, RiskTier::R1)],
            secret: SECRET.into(),
        }
    }

    pub fn manifest(&self) -> PluginManifest {
        let mut manifest = PluginManifest {
            api_version: "plugins.jani.dev/v1alpha1".into(),
            kind: "Plugin".into(),
            metadata: PluginMetadata {
                id: self.id.clone(),
                name: self.name.clone(),
                version: self.version.clone(),
                publisher: "Acme".into(),
            },
            spec: PluginSpec {
                kind: PluginKind::Tool,
                runtime: PluginRuntime {
                    runtime_type: "sidecar".into(),
                    artifact: self.artifact_name.clone(),
                    artifact_sha256: Some(sha256_hex(&self.artifact_bytes)),
                    entrypoint: String::new(),
                },
                capabilities: self.capabilities.clone(),
                requested_permissions: None,
                ui: self.ui.clone(),
            },
            integrity: None,
        };
        sign_manifest(&mut manifest, &self.secret, KEY_ID);
        manifest
    }

    fn entry(&self) -> CatalogEntry {
        CatalogEntry {
            summary: self.summary.clone(),
            manifest: self.manifest(),
            artifact: Some(CatalogArtifact {
                path: format!("artifacts/{}-{}", self.id, self.version),
                sha256: sha256_hex(&self.artifact_bytes),
                bytes: self.artifact_bytes.len() as u64,
            }),
        }
    }
}

pub fn sign_manifest(manifest: &mut PluginManifest, secret: &str, key_id: &str) {
    manifest.integrity = None;
    let digest = manifest.computed_digest();
    let signature = sign_hex(secret, digest.as_bytes()).unwrap();
    manifest.integrity = Some(PluginIntegrity {
        digest,
        signature,
        key_id: key_id.into(),
    });
}

/// A published catalog folder: `catalog.json` plus `artifacts/`.
pub struct Published {
    pub dir: PathBuf,
}

impl Published {
    pub fn catalog_path(&self) -> PathBuf {
        self.dir.join("catalog.json")
    }
}

/// Write `plugins` as a catalog signed by `secret`, with each artifact on disk.
pub fn publish(dir: &Path, plugins: &[Plugin], secret: &str) -> Published {
    publish_entries(dir, plugins.iter().map(Plugin::entry).collect(), secret);
    for plugin in plugins {
        write_artifact(dir, plugin);
    }
    Published {
        dir: dir.to_path_buf(),
    }
}

pub fn write_artifact(dir: &Path, plugin: &Plugin) {
    let path = dir.join(format!("artifacts/{}-{}", plugin.id, plugin.version));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, &plugin.artifact_bytes).unwrap();
}

/// Sign and write already-built entries, for tests that bend an entry first.
pub fn publish_entries(dir: &Path, entries: Vec<CatalogEntry>, secret: &str) {
    fs::create_dir_all(dir).unwrap();
    let mut catalog = PluginCatalog {
        api_version: API_VERSION.into(),
        kind: KIND.into(),
        metadata: CatalogMetadata {
            name: "Acme catalog".into(),
            generated_at: "2026-12-02T00:00:00Z".into(),
        },
        entries,
        integrity: None,
    };
    catalog.sign(secret, KEY_ID).unwrap();
    fs::write(
        dir.join("catalog.json"),
        serde_json::to_vec_pretty(&catalog).unwrap(),
    )
    .unwrap();
}

pub fn entry_for(plugin: &Plugin) -> CatalogEntry {
    plugin.entry()
}

pub fn digest_of(plugin: &Plugin) -> String {
    plugin.manifest().computed_digest()
}

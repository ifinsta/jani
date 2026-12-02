//! A signed list of plugins an operator can install from inside the workspace.
//!
//! The catalog adds nothing to what is trusted. Its own signature and the
//! signature on every manifest inside it are checked against the same
//! `--plugin-key` roots as a plugin put on the server by hand, and a catalog can
//! never introduce a key. Each entry pins the exact bytes of its artifact.

use crate::types::{sha256_hex, PluginManifest};
use serde::{Deserialize, Serialize};

pub const API_VERSION: &str = "plugins.jani.dev/catalog/v1";
pub const KIND: &str = "PluginCatalog";
pub const MAX_ENTRIES: usize = 256;
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogMetadata {
    pub name: String,
    #[serde(default)]
    pub generated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogArtifact {
    /// Relative to the catalog's own location.
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogEntry {
    pub summary: String,
    pub manifest: PluginManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<CatalogArtifact>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogIntegrity {
    pub key_id: String,
    pub digest: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginCatalog {
    pub api_version: String,
    pub kind: String,
    pub metadata: CatalogMetadata,
    pub entries: Vec<CatalogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<CatalogIntegrity>,
}

impl PluginCatalog {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let catalog: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid plugin catalog: {e}"))?;
        if catalog.api_version != API_VERSION || catalog.kind != KIND {
            return Err(format!(
                "unsupported plugin catalog {} {}",
                catalog.api_version, catalog.kind
            ));
        }
        if catalog.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "a plugin catalog holds at most {MAX_ENTRIES} entries"
            ));
        }
        Ok(catalog)
    }

    /// Digest of everything the signature covers: the catalog without `integrity`.
    pub fn computed_digest(&self) -> String {
        let mut clone = self.clone();
        clone.integrity = None;
        sha256_hex(&serde_json::to_vec(&clone).unwrap_or_default())
    }

    /// For tests and fixtures; real catalogs are signed offline by `jani-issuer catalog`.
    #[cfg(any(test, feature = "test-keys"))]
    pub fn sign(&mut self, secret_hex: &str, key_id: &str) -> Result<(), String> {
        let digest = self.computed_digest();
        let signature = crate::crypto::sign_hex(secret_hex, digest.as_bytes())?;
        self.integrity = Some(CatalogIntegrity {
            key_id: key_id.to_string(),
            digest,
            signature,
        });
        Ok(())
    }

    /// Verify the catalog signature. Entries are verified one by one by the
    /// caller, so one bad or revoked plugin does not hide the rest.
    pub fn verify(&self, trusted: &[String], revoked: &[String]) -> Result<(), String> {
        let integrity = self
            .integrity
            .as_ref()
            .ok_or("the plugin catalog is not signed")?;
        let digest = self.computed_digest();
        if integrity.digest != digest {
            return Err("the plugin catalog digest does not match its contents".into());
        }
        crate::crypto::verify_signature_with_revoked(
            trusted,
            revoked,
            &integrity.key_id,
            digest.as_bytes(),
            &integrity.signature,
        )
        .map_err(|e| format!("the plugin catalog signature was rejected: {e}"))
    }
}

/// A path that stays inside the folder or URL the catalog came from.
pub fn safe_relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 200
        && !path.starts_with('/')
        && !path.contains(['\\', ':', '?', '#', '%'])
        && !path.chars().any(|c| c.is_control() || c.is_whitespace())
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PluginIntegrity, PluginKind, PluginMetadata, PluginRuntime, PluginSpec};

    const SECRET: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    fn keys() -> Vec<String> {
        vec![format!(
            "pub:{}",
            crate::crypto::public_key_hex(SECRET).unwrap()
        )]
    }

    pub fn signed_manifest(id: &str) -> PluginManifest {
        let mut manifest = PluginManifest {
            api_version: "plugins.jani.dev/v1alpha1".into(),
            kind: "Plugin".into(),
            metadata: PluginMetadata {
                id: id.into(),
                name: "Tool".into(),
                version: "1.0.0".into(),
                publisher: "example".into(),
            },
            spec: PluginSpec {
                kind: PluginKind::Tool,
                runtime: PluginRuntime {
                    runtime_type: "sidecar".into(),
                    artifact: "bin/tool".into(),
                    artifact_sha256: Some("a".repeat(64)),
                    entrypoint: String::new(),
                },
                capabilities: vec![],
                requested_permissions: None,
                ui: None,
            },
            integrity: None,
        };
        let digest = manifest.computed_digest();
        let signature = crate::crypto::sign_hex(SECRET, digest.as_bytes()).unwrap();
        manifest.integrity = Some(PluginIntegrity {
            key_id: "pub".into(),
            digest,
            signature,
        });
        manifest
    }

    fn catalog() -> PluginCatalog {
        PluginCatalog {
            api_version: API_VERSION.into(),
            kind: KIND.into(),
            metadata: CatalogMetadata {
                name: "test".into(),
                generated_at: "2026-12-02T00:00:00Z".into(),
            },
            entries: vec![CatalogEntry {
                summary: "A tool".into(),
                manifest: signed_manifest("com.example.tool"),
                artifact: Some(CatalogArtifact {
                    path: "bin/tool".into(),
                    sha256: "a".repeat(64),
                    bytes: 3,
                }),
            }],
            integrity: None,
        }
    }

    #[test]
    fn a_signed_catalog_verifies_and_a_changed_one_does_not() {
        let mut catalog = catalog();
        catalog.sign(SECRET, "pub").unwrap();
        let bytes = serde_json::to_vec(&catalog).unwrap();
        let parsed = PluginCatalog::parse(&bytes).unwrap();
        parsed.verify(&keys(), &[]).unwrap();
        let mut forged = parsed.clone();
        forged.entries[0].summary = "Something else".into();
        assert!(forged.verify(&keys(), &[]).unwrap_err().contains("digest"));
    }

    #[test]
    fn an_unsigned_untrusted_or_revoked_catalog_is_refused() {
        let mut catalog = catalog();
        assert!(catalog
            .verify(&keys(), &[])
            .unwrap_err()
            .contains("not signed"));
        catalog.sign(SECRET, "pub").unwrap();
        assert!(
            catalog.verify(&[], &[]).is_err(),
            "no trust root, no catalog"
        );
        assert!(catalog.verify(&keys(), &["pub".into()]).is_err());
    }

    #[test]
    fn manifests_inside_are_checked_by_the_same_rule_as_installed_ones() {
        let manifest = signed_manifest("com.example.tool");
        manifest.verify_signed(&keys(), &[]).unwrap();
        let mut tampered = manifest.clone();
        tampered.metadata.version = "9.9.9".into();
        assert!(tampered
            .verify_signed(&keys(), &[])
            .unwrap_err()
            .contains("digest does not match"));
        let mut unsigned = manifest;
        unsigned.integrity = None;
        assert!(unsigned
            .verify_signed(&keys(), &[])
            .unwrap_err()
            .contains("not signed"));
    }

    #[test]
    fn unknown_fields_wrong_versions_and_oversized_lists_are_refused() {
        assert!(PluginCatalog::parse(b"{}").is_err());
        let mut value = serde_json::to_value(catalog()).unwrap();
        value["extra"] = true.into();
        assert!(PluginCatalog::parse(value.to_string().as_bytes()).is_err());
        let mut wrong = catalog();
        wrong.api_version = "plugins.jani.dev/catalog/v9".into();
        assert!(PluginCatalog::parse(&serde_json::to_vec(&wrong).unwrap()).is_err());
        let mut big = catalog();
        let entry = big.entries[0].clone();
        big.entries = vec![entry; MAX_ENTRIES + 1];
        assert!(PluginCatalog::parse(&serde_json::to_vec(&big).unwrap()).is_err());
    }

    #[test]
    fn artifact_paths_cannot_leave_their_folder() {
        for good in ["bin/tool", "tool-1.0.0.bin", "a/b/c"] {
            assert!(safe_relative(good), "{good}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "./a",
            "a\\b",
            "C:x",
            "a?b",
            "a#b",
            "a%2e",
            "a b",
            "a\nb",
        ] {
            assert!(!safe_relative(bad), "{bad:?}");
        }
    }
}

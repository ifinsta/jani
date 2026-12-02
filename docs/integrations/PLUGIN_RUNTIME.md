---
id: JANI-INT-004
title: "Plugin lifecycle and runtime"
status: implemented-partial
owner: backend/server
version: 1.1.0
last-reviewed: 2026-12-02
source:
  - backend/server/src/plugins.rs
  - backend/server/src/plugin_install.rs
  - backend/server/src/plugin_host.rs
  - backend/server/src/plugin_ui.rs
  - backend/core/src/plugin_access.rs
  - backend/core/src/plugin_catalog.rs
tests:
  - backend/server/tests/plugin_catalog.rs
  - backend/server/tests/ui.rs
---

# Plugin lifecycle and runtime

## Implemented current boundary
- Manifest discovery validates signature/integrity metadata and lists declared capabilities. Only signed sidecar plugins execute, on Linux with bubblewrap; `builtin` and `wasm` are declared but not executable. A plugin with a valid manifest and no executor stays inert.
- **Catalog.** `--plugin-catalog SRC` names a signed `PluginCatalog` (`apiVersion: plugins.jani.dev/catalog/v1`): `metadata`, `entries[]` of `{summary, manifest, artifact{path, sha256, bytes}}`, and `integrity{keyId, digest, signature}` over the digest of the catalog without `integrity`. Sign it with `jani-issuer sign-catalog` after each manifest was signed with `sign-plugin`. The catalog and every manifest are verified against the existing `--plugin-key` roots, so a catalog cannot add a trust root. Artifact paths must stay inside the catalog's folder or address; the artifact's sha256 must equal the one the signed manifest pins; HTTPS only (loopback `http` only with `--allow-insecure-local-update`); at most 256 entries and 64 MiB per artifact. One bad entry is marked and the rest stay installable; a catalog that fails its own signature is refused whole.
- **Install** (`jani plugins install`, or the Plugins page) is operator-only and refused for governed runs and hosted workspaces. It installs only the digest the operator reviewed, refuses a downgrade and replacing a hand-placed plugin, journals `plugin.admin` before any file is written, writes the artifact then the manifest, reloads to verify, and rolls back on failure. New plugins start **off**.
- **Access.** `<state-dir>/plugin-access.json` holds per-plugin rules: `enabled`, `only{principals, groups}` and `blocked{principals, groups}`. Absent means on for everyone. It is read on every check; blocked beats only; an unreadable file turns every plugin off. The broker refuses a plugin the caller may not use (`plugin_not_available`) and the model's catalog line is rebuilt each turn from what the caller may use. People and teams come from the verified identity (`principal`, `groups`).
- **Commands and panels.** A signed manifest may add `spec.ui`: `commands[]` (`name`, `title`, `description`, `capability`, `arguments[]`, `fixed`, `view`) and `panels[]` (`id`, `title`, `description`, `capability`, `arguments`, `view`). Views are `table`, `list`, `facts` or `text`, addressed by JSON Pointer. Unknown fields are rejected, so there is no way to ship markup or script. Limits: 16 commands, 8 panels, 8 arguments per command. A panel's capability must be read-only, risk R1 or below, with no approval. Jani renders results server-side into clipped plain strings and every call goes through the broker (policy, budget, approvals, journal). A manifest without `ui` has the same digest as before.
## Proposed runtime (not yet implemented beyond the above)
1. Pin plugin publisher, digest and version; reject unknown trust roots and revoked packages.
2. Run untrusted code in a separately confined process/WASM instance with no ambient filesystem, network or provider secret authority.
3. Grant only explicit broker-mediated capabilities and a signed workload context; reevaluate permissions on each call.
4. Enforce per-plugin CPU, wall-time, memory, output, network and data-class limits; isolate tenant state.
5. Journal invocation, denial, external effects and plugin version; independently verify return classification.
## Failure and rollout
- Revoke/disconnect compromised plugins, stage upgrades, allow safe rollback and include crash recovery tests.
## Acceptance
- Plugin with valid manifest but no executor remains inert; forged signature and native executable attempts refuse.
- A catalog signed by an untrusted key, a plugin signed by another key, a tampered or swapped artifact, a path that climbs out of the catalog, a stale digest, a downgrade, a hand-placed collision and a governed run all refuse and install nothing (`tests/plugin_catalog.rs`).

## Review and compatibility
Changes to protocol, manifests, identity or model tools require compatibility and fail-closed negative tests. Do not infer production readiness from a proposal.

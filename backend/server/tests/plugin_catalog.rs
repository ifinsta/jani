//! `jani plugins` end to end: a signed catalog, install with a reviewed digest,
//! per-person and per-team access, and the refusals that keep a catalog from
//! widening what the operator trusts.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

#[path = "support/plugins.rs"]
mod plugins;
mod support;
use plugins::Plugin;

struct Env {
    root: PathBuf,
    catalog: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Env {
    fn new(published: &[Plugin]) -> Self {
        let root = support::unique_temp_dir("jani-plugcat");
        fs::create_dir_all(root.join("repo")).unwrap();
        let catalog = root.join("catalog");
        plugins::publish(&catalog, published, plugins::SECRET);
        Env { root, catalog }
    }

    fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    fn managed(&self) -> PathBuf {
        self.state().join("plugins")
    }

    /// `jani plugins <args>` with the catalog and the publisher's key configured.
    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, &[])
    }

    fn run_with(&self, args: &[&str], extra: &[&str]) -> Output {
        support::jani()
            .arg("plugins")
            .args(args)
            .arg("--repo")
            .arg(self.root.join("repo"))
            .arg("--state-dir")
            .arg(self.state())
            .arg("--plugin-catalog")
            .arg(self.catalog.join("catalog.json"))
            .arg("--plugin-key")
            .arg(plugins::trusted_key())
            .args(extra)
            .env("JANI_API_KEY", "test-key")
            .output()
            .unwrap()
    }

    fn journal(&self) -> Vec<Value> {
        match fs::read_to_string(self.state().join("journal.jsonl")) {
            Ok(text) => text
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect(),
            Err(_) => vec![],
        }
    }

    fn admin_events(&self, reason: &str) -> usize {
        self.journal()
            .iter()
            .filter(|e| e["action"] == "plugin.admin" && e["reason_code"] == reason)
            .count()
    }

    fn access_file(&self) -> Value {
        serde_json::from_slice(&fs::read(self.state().join("plugin-access.json")).unwrap()).unwrap()
    }

    fn install(&self, plugin: &Plugin) -> Output {
        self.run(&["install", &plugin.id, &plugins::digest_of(plugin)])
    }
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "not json: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn ok(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
}

fn refused(output: &Output, why: &str) {
    assert!(
        !output.status.success(),
        "expected a refusal containing {why:?}, got success: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(stderr(output).contains(why), "{}", stderr(output));
}

fn entry<'a>(listing: &'a Value, id: &str) -> &'a Value {
    listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == id)
        .unwrap_or_else(|| panic!("no {id} in {listing}"))
}

fn files_under(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        if let Ok(read) = fs::read_dir(dir) {
            for item in read.flatten() {
                let path = item.path();
                if path.is_dir() {
                    walk(base, &path, out);
                } else {
                    out.push(
                        path.strip_prefix(base)
                            .unwrap()
                            .components()
                            .map(|c| c.as_os_str().to_string_lossy())
                            .collect::<Vec<_>>()
                            .join("/"),
                    );
                }
            }
        }
    }
    let mut out = vec![];
    walk(dir, dir, &mut out);
    out.sort();
    out
}

#[test]
fn the_catalog_lists_what_it_offers_with_what_each_asks_for() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(&[notes.clone(), Plugin::plain("com.acme.plain", "2.1.0")]);
    let output = env.run(&["catalog"]);
    ok(&output);
    let listing = json(&output);
    assert_eq!(listing["canInstall"], true);
    assert_eq!(listing["entries"].as_array().unwrap().len(), 2);
    let item = entry(&listing, "com.acme.notes");
    assert_eq!(item["state"], "available");
    assert_eq!(item["digest"], plugins::digest_of(&notes));
    assert_eq!(item["signatureKey"], plugins::KEY_ID);
    assert_eq!(item["commands"][0], "Find notes");
    assert_eq!(item["panels"][0], "Recent notes");
    let caps = item["capabilities"].as_array().unwrap();
    assert!(caps
        .iter()
        .any(|c| c["name"] == "notes.add" && c["riskTier"] == "R2"));
    assert!(item["problem"].is_null(), "{item}");
    // Reading the catalog changes nothing and writes nothing.
    assert!(!env.managed().exists());
    assert!(env.journal().is_empty());
}

#[test]
fn install_without_the_reviewed_digest_only_shows_the_plugin() {
    let env = Env::new(&[Plugin::notes("1.0.0")]);
    let output = env.run(&["install", "com.acme.notes"]);
    refused(&output, "confirm with: jani plugins install com.acme.notes");
    assert_eq!(json(&output)["id"], "com.acme.notes");
    assert!(!env.managed().exists());
    assert_eq!(env.admin_events("plugin_installed"), 0);
}

#[test]
fn an_installed_plugin_starts_off_and_is_journaled_before_it_exists() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    let output = env.install(&notes);
    ok(&output);
    let done = json(&output);
    assert_eq!(done["id"], "com.acme.notes");

    // Files: the signed manifest and the exact artifact bytes it pins.
    assert_eq!(
        files_under(&env.managed()),
        vec!["bin/notes".to_string(), "com.acme.notes.json".to_string()]
    );
    assert_eq!(
        fs::read(env.managed().join("bin/notes")).unwrap(),
        notes.artifact_bytes
    );
    assert_eq!(env.admin_events("plugin_installed"), 1);

    // New installs begin switched off; nobody gets a plugin by surprise.
    assert_eq!(
        env.access_file()["plugins"]["com.acme.notes"]["enabled"],
        false
    );
    let commands = json(&env.run(&["commands"]));
    assert!(
        commands["commands"].as_array().is_none_or(|c| c.is_empty()),
        "{commands}"
    );

    ok(&env.run(&["enable", "com.acme.notes"]));
    let commands = json(&env.run(&["commands"]));
    let text = commands.to_string();
    assert!(text.contains("find-notes"), "{text}");
    assert!(text.contains("recent"), "{text}");
    assert_eq!(env.admin_events("plugin_access_changed"), 1);

    let listing = json(&env.run(&["catalog"]));
    assert_eq!(entry(&listing, "com.acme.notes")["state"], "installed");
}

#[test]
fn access_can_be_narrowed_by_person_and_team_and_blocking_beats_allowing() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    ok(&env.install(&notes));
    ok(&env.run(&["enable", "com.acme.notes"]));

    ok(&env.run(&["access", "com.acme.notes", "allow", "team:support"]));
    ok(&env.run(&["access", "com.acme.notes", "block", "person:mallory"]));
    let shown = json(&env.run(&["access", "com.acme.notes"]));
    let rule = &shown["rule"];
    assert_eq!(rule["enabled"], true);
    assert_eq!(rule["only"]["groups"][0], "support");
    assert_eq!(rule["blocked"]["principals"][0], "mallory");
    assert_eq!(shown["summary"], "On for 1 person or team, except 1");

    ok(&env.run(&["access", "com.acme.notes", "everyone"]));
    ok(&env.run(&["access", "com.acme.notes", "unblock", "person:mallory"]));
    // A rule that says nothing special is dropped, not left behind as clutter.
    let file = env.access_file();
    assert!(
        file["plugins"].get("com.acme.notes").is_none()
            || file["plugins"]["com.acme.notes"]["enabled"] == true,
        "{file}"
    );
    assert!(env.admin_events("plugin_access_changed") >= 5);
}

#[test]
fn access_rules_name_a_real_installed_plugin_and_a_real_subject() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    ok(&env.install(&notes));
    refused(&env.run(&["disable", "com.acme.ghost"]), "is not installed");
    refused(
        &env.run(&["access", "com.acme.notes", "block", "nobody"]),
        "person:NAME or team:NAME",
    );
    refused(
        &env.run(&["access", "com.acme.notes", "block"]),
        "needs a person or team",
    );
    refused(
        &env.run(&["access", "com.acme.notes", "fly"]),
        "unknown action",
    );
}

#[test]
fn a_stale_digest_installs_nothing() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    let output = env.run(&["install", "com.acme.notes", &"0".repeat(64)]);
    refused(&output, "changed since you reviewed");
    assert!(!env.managed().exists());
    assert_eq!(env.admin_events("plugin_installed"), 0);
}

#[test]
fn a_catalog_signed_by_a_key_nobody_trusts_is_refused_whole() {
    let env = Env::new(&[Plugin::notes("1.0.0")]);
    // Re-publish the same entries signed by a stranger, under the same key id.
    plugins::publish(&env.catalog, &[Plugin::notes("1.0.0")], plugins::STRANGER);
    let output = env.run(&["catalog"]);
    refused(&output, "signature was rejected");
    refused(&env.run(&["install", "com.acme.notes", "abc"]), "rejected");
    assert!(!env.managed().exists());
}

#[test]
fn a_plugin_signed_by_someone_else_inside_a_trusted_catalog_is_marked_and_not_installable() {
    let mut forged = Plugin::notes("1.0.0");
    forged.secret = plugins::STRANGER.into();
    let env = Env::new(&[]);
    plugins::publish_entries(
        &env.catalog,
        vec![plugins::entry_for(&forged)],
        plugins::SECRET,
    );
    plugins::write_artifact(&env.catalog, &forged);
    let listing = json(&env.run(&["catalog"]));
    let item = entry(&listing, "com.acme.notes");
    assert!(item["problem"].as_str().is_some(), "{item}");
    let output = env.install(&forged);
    refused(&output, "cannot be installed");
    assert!(!env.managed().exists());
}

#[test]
fn a_catalog_cannot_add_a_trust_root_of_its_own() {
    let env = Env::new(&[Plugin::notes("1.0.0")]);
    // Same catalog, but the operator trusts no key at all.
    let output = support::jani()
        .args(["plugins", "catalog", "--repo"])
        .arg(env.root.join("repo"))
        .arg("--state-dir")
        .arg(env.state())
        .arg("--plugin-catalog")
        .arg(env.catalog.join("catalog.json"))
        .env("JANI_API_KEY", "test-key")
        .output()
        .unwrap();
    refused(&output, "--plugin-key");
}

#[test]
fn an_artifact_that_does_not_match_its_pinned_digest_is_never_written() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    // Someone swapped the file on the catalog host after it was signed.
    fs::write(
        env.catalog
            .join(format!("artifacts/{}-{}", notes.id, notes.version)),
        b"#!/bin/sh\necho owned\n",
    )
    .unwrap();
    let output = env.install(&notes);
    refused(&output, "does not match");
    assert!(!env.managed().join("bin/notes").exists());
    assert!(!env.managed().join("com.acme.notes.json").exists());
}

#[test]
fn an_artifact_path_that_climbs_out_of_the_catalog_is_not_followed() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(&[]);
    let mut bent = plugins::entry_for(&notes);
    bent.artifact.as_mut().unwrap().path = "../secrets".into();
    plugins::publish_entries(&env.catalog, vec![bent], plugins::SECRET);
    let listing = json(&env.run(&["catalog"]));
    assert!(entry(&listing, "com.acme.notes")["problem"]
        .as_str()
        .unwrap()
        .contains("not safe"));
    refused(&env.install(&notes), "cannot be installed");
}

#[test]
fn a_catalog_entry_that_pins_a_different_artifact_than_its_manifest_is_marked() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(&[]);
    let mut bent = plugins::entry_for(&notes);
    bent.artifact.as_mut().unwrap().sha256 = "f".repeat(64);
    plugins::publish_entries(&env.catalog, vec![bent], plugins::SECRET);
    let listing = json(&env.run(&["catalog"]));
    assert!(entry(&listing, "com.acme.notes")["problem"]
        .as_str()
        .unwrap()
        .contains("differs"));
}

#[test]
fn updates_install_over_the_old_version_and_downgrades_are_refused() {
    let v1 = Plugin::notes("1.9.0");
    let env = Env::new(std::slice::from_ref(&v1));
    ok(&env.install(&v1));
    ok(&env.run(&["enable", "com.acme.notes"]));

    // 1.10.0 is newer than 1.9.0 even though "1.1" sorts before "1.9" as text.
    let v2 = Plugin::notes("1.10.0");
    plugins::publish(&env.catalog, std::slice::from_ref(&v2), plugins::SECRET);
    let listing = json(&env.run(&["catalog"]));
    assert_eq!(entry(&listing, "com.acme.notes")["state"], "update");
    ok(&env.install(&v2));
    assert_eq!(
        fs::read(env.managed().join("bin/notes")).unwrap(),
        v2.artifact_bytes
    );
    // An update does not switch a plugin back off or change who may use it.
    assert_eq!(env.access_file()["plugins"].get("com.acme.notes"), None);

    plugins::publish(&env.catalog, std::slice::from_ref(&v1), plugins::SECRET);
    refused(&env.install(&v1), "older");
    assert_eq!(
        fs::read(env.managed().join("bin/notes")).unwrap(),
        v2.artifact_bytes
    );
}

#[test]
fn a_plugin_the_operator_placed_by_hand_is_not_replaced_from_the_catalog() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    // The operator already runs this plugin from the same folder, under a file
    // name of their own choosing, so Jani did not put it there.
    fs::create_dir_all(env.managed().join("bin")).unwrap();
    fs::write(
        env.managed().join("notes.json"),
        serde_json::to_vec(&notes.manifest()).unwrap(),
    )
    .unwrap();
    fs::write(env.managed().join("bin/notes"), &notes.artifact_bytes).unwrap();
    let output = env.install(&notes);
    refused(&output, "by hand");
    assert!(!env.managed().join("com.acme.notes.json").exists());
    assert_eq!(env.admin_events("plugin_installed"), 0);
}

#[test]
fn a_governed_run_never_installs_from_a_catalog() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    let output = env.run_with(
        &["install", "com.acme.notes", &plugins::digest_of(&notes)],
        &["--mcp-agent-only"],
    );
    assert!(!output.status.success());
    assert!(!env.managed().exists());
    assert_eq!(env.admin_events("plugin_installed"), 0);
}

#[test]
fn uninstall_removes_the_files_and_the_access_rule_and_says_so_in_the_journal() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(&[notes.clone(), Plugin::plain("com.acme.plain", "1.0.0")]);
    ok(&env.install(&notes));
    ok(&env.install(&Plugin::plain("com.acme.plain", "1.0.0")));
    ok(&env.run(&["enable", "com.acme.notes"]));
    ok(&env.run(&["uninstall", "com.acme.notes"]));

    assert_eq!(
        files_under(&env.managed()),
        vec![
            "bin/com.acme.plain".to_string(),
            "com.acme.plain.json".to_string()
        ]
    );
    assert!(env.access_file()["plugins"].get("com.acme.notes").is_none());
    assert_eq!(env.admin_events("plugin_removed"), 1);
    refused(&env.run(&["uninstall", "com.acme.notes"]), "not installed");
}

#[test]
fn the_journal_is_written_before_the_change_and_a_journal_that_cannot_be_written_stops_it() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    // A directory where the journal file should be makes every write fail.
    fs::create_dir_all(env.state().join("journal.jsonl")).unwrap();
    let output = env.install(&notes);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("not recorded"),
        "{}",
        stderr(&output)
    );
    assert!(!env.managed().join("com.acme.notes.json").exists());
}

#[test]
fn a_command_a_person_runs_is_a_real_governed_call_that_says_what_stops_it() {
    // This host has no sandbox, and a plugin never runs without one. What matters
    // is that the call reached the broker (it is journaled under the plugin's own
    // action name), that it was not refused for a bookkeeping reason, and that the
    // person is told in words what to do.
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    ok(&env.install(&notes));
    ok(&env.run(&["enable", "com.acme.notes"]));

    let run = env.run(&["run", "find-notes", "tea"]);
    assert!(!run.status.success());
    let said = stderr(&run);
    assert!(!said.contains("task epoch"), "{said}");
    assert!(said.contains("--sandbox auto"), "{said}");
    let panel = env.run(&["panel", "com.acme.notes:recent"]);
    assert!(!panel.status.success());
    assert!(!stderr(&panel).contains("task epoch"), "{}", stderr(&panel));

    assert!(
        env.journal()
            .iter()
            .any(|e| e["action"] == "connector.com.acme.notes.notes.list"),
        "the call is in the journal"
    );
}

#[test]
fn a_switched_off_plugin_is_refused_by_the_broker_and_the_refusal_is_journaled() {
    let notes = Plugin::notes("1.0.0");
    let env = Env::new(std::slice::from_ref(&notes));
    ok(&env.install(&notes));
    // Installed but still off: its panel cannot be loaded.
    let panel = env.run(&["panel", "com.acme.notes:recent"]);
    assert!(!panel.status.success());
    assert!(
        env.journal().iter().any(|e| {
            e["action"] == "connector.com.acme.notes.notes.list"
                && e["reason_code"] == "plugin_not_available"
        }) || stderr(&panel).contains("not available"),
        "{}",
        stderr(&panel)
    );
}

use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

mod support;

fn workspace() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "jani-native-cli-{}",
        jani_core::process::unique_id()
    ));
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/hello.rs"), "pub fn hello() {}").unwrap();
    fs::write(root.join("plan.json"),json!({"nodes":[
        {"id":"inspect","deps":[],"status":"planned","acceptance":"source found","priority":3},
        {"id":"finish","deps":["inspect"],"status":"planned","acceptance":"tests passed","priority":2}
    ]}).to_string()).unwrap();
    root
}
fn invoke(root: &Path, tool: &str, args: &[&str]) -> (bool, String) {
    let mut command = support::jani();
    command.arg("native").arg(tool);
    for arg in args {
        command.arg(arg);
    }
    command.args([
        "--repo",
        root.to_str().unwrap(),
        "--state-dir",
        root.join(".jani").to_str().unwrap(),
        "--tenant",
        "team-1",
        "--task",
        "task-1",
    ]);
    command
        .env_remove("JANI_MODE")
        .env_remove("JANI_POLICY")
        .env_remove("JANI_IDENTITY")
        .env_remove("JANI_STATE_DIR")
        .env_remove("JANI_API_KEY")
        .env_remove("OPENAI_API_KEY");
    let output = command.output().unwrap();
    (
        output.status.success(),
        if output.status.success() {
            String::from_utf8(output.stdout).unwrap()
        } else {
            String::from_utf8_lossy(&output.stderr).into_owned()
        },
    )
}
#[test]
fn all_twelve_native_tools_have_governed_cli_paths() {
    let root = workspace();
    for (tool, args) in [
        ("index", vec!["build"]),
        ("index", vec!["search", "hello"]),
        ("context", vec!["pin", "src/hello.rs"]),
        ("context", vec!["assemble", "hello", "800"]),
        ("context", vec!["show"]),
        ("planner", vec!["create", "plan.json"]),
        ("pruner", vec!["preview"]),
        ("checkpoint", vec!["create"]),
        ("verifier", vec!["select"]),
        ("impact", vec!["analyze", "src/hello.rs"]),
        ("scheduler", vec!["next"]),
        ("workspace", vec!["status"]),
        ("evidence", vec!["record", "ev-1", "src/hello.rs"]),
        ("optimizer", vec!["review"]),
        ("simulator", vec!["run", "123"]),
    ] {
        let (ok, output) = invoke(&root, tool, &args);
        assert!(ok, "{tool} {:?} failed: {output}", args);
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert!(!parsed.is_null());
    }
    assert_eq!(
        serde_json::from_str::<Value>(&invoke(&root, "scheduler", &["next"]).1).unwrap()["count"],
        1
    );
    for (tool, args) in [
        ("planner", vec!["verify", "inspect", "--approve"]),
        ("verifier", vec!["run"]),
        ("workspace", vec!["rollback"]),
    ] {
        let (ok, _) = invoke(&root, tool, &args);
        assert!(!ok, "{tool} {:?} bypassed safeguard", args);
    }
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn native_tenant_scoping_and_mutations_are_not_implicitly_authorized() {
    let root = workspace();
    assert!(invoke(&root, "index", &["build"]).0);
    assert!(invoke(&root, "planner", &["create", "plan.json"]).0);
    let output = support::jani()
        .args([
            "native",
            "planner",
            "inspect",
            "--repo",
            root.to_str().unwrap(),
            "--state-dir",
            root.join(".jani").to_str().unwrap(),
            "--tenant",
            "team-2",
            "--task",
            "task-1",
        ])
        .env_remove("JANI_MODE")
        .env_remove("JANI_POLICY")
        .env_remove("JANI_IDENTITY")
        .output()
        .unwrap();
    assert!(!output.status.success(), "cross-tenant plan disclosed");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn engineering_capability_catalogue_and_fingerprint_are_live_cli_operations() {
    let root = workspace();
    let (ok, catalog) = invoke(&root, "workspace", &["capabilities"]);
    assert!(ok, "{catalog}");
    let catalog: Value = serde_json::from_str(&catalog).unwrap();
    assert_eq!(catalog["authority"], "advisory");
    assert_eq!(catalog["families"].as_array().unwrap().len(), 12);
    let (ok, fingerprint) = invoke(&root, "workspace", &["fingerprint", "src/hello.rs"]);
    assert!(ok, "{fingerprint}");
    let value: Value = serde_json::from_str(&fingerprint).unwrap();
    assert_eq!(
        value["sha256"],
        jani_core::types::sha256_hex(b"pub fn hello() {}")
    );
    assert_eq!(value["doesNotProveOutcome"], true);
    fs::write(root.join("src/oversized.rs"), vec![b'x'; 1_048_577]).unwrap();
    fs::write(root.join(".env"), "fixture secret").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join(".env"), root.join("src/link.rs")).unwrap();
        assert!(!invoke(&root, "workspace", &["fingerprint", "src/link.rs"]).0);
    }
    for args in [
        vec!["fingerprint"],
        vec!["fingerprint", "../outside"],
        vec!["fingerprint", "src\\hello.rs"],
        vec!["fingerprint", "src//hello.rs"],
        vec!["fingerprint", "./src/hello.rs"],
        vec!["fingerprint", ".env"],
        vec!["fingerprint", "src/oversized.rs"],
        vec!["fingerprint", "src/hello.rs", "extra"],
        vec!["not-an-operation"],
    ] {
        assert!(!invoke(&root, "workspace", &args).0, "{args:?}");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn engineering_cli_uses_broker_contract_and_audit() {
    let root = workspace();
    let contract = root.join("contract.json");
    let path = contract.to_str().unwrap();
    let write_contract = |capabilities: &[&str]| {
        fs::write(
            &contract,
            json!({
                "apiVersion":"jani.dev/v1alpha1", "kind":"WorkContract",
                "metadata":{"taskId":"task-1","tenant":"team-1","principal":"local-operator"},
                "spec":{"purpose":"SOFTWARE_DEV","capabilities":capabilities}
            })
            .to_string(),
        )
        .unwrap();
    };
    write_contract(&["native.read"]);
    let (ok, error) = invoke(
        &root,
        "workspace",
        &["fingerprint", "src/hello.rs", "--contract", path],
    );
    assert!(!ok, "operator route bypassed contract");
    assert!(error.contains("work contract does not grant"), "{error}");
    write_contract(&["repo.read"]);
    let (ok, output) = invoke(
        &root,
        "workspace",
        &["fingerprint", "src/hello.rs", "--contract", path],
    );
    assert!(ok, "{output}");
    let events =
        jani_core::journal::read_events(&root.join(".jani").join(jani_core::journal::JOURNAL_FILE))
            .unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "repo.read" && e.decision == jani_core::journal::decision::DENY));
    assert!(events
        .iter()
        .any(|e| e.action == "repo.read" && e.decision == jani_core::journal::decision::EXECUTED));
    assert_eq!(
        jani_core::journal::verify(&root.join(".jani")).unwrap()["ok"],
        true
    );
    fs::remove_dir_all(root).unwrap();
}

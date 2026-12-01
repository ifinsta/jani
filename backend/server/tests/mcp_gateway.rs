//! Contract conformance from the real Jani CLI without model credentials.
//! Creates short-lived signed fixtures locally; signing keys never enter Jani.
use ed25519_dalek::{Signer, SigningKey};
use jani_core::identity::{IdentityAssertion, IdentitySignature};
use jani_core::types::{now_unix, Classification};
use jani_mcp::{Delegation, McpContract, Mode, Operation, Server, Signature, PROTOCOL};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};

mod support;

fn key(seed: u8, label: &str) -> String {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    format!("{label}:{}", hex::encode(sk.verifying_key().to_bytes()))
}
fn sign_bytes(bytes: &[u8], seed: u8, label: &str) -> Signature {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    Signature {
        key_id: label.into(),
        value: hex::encode(sk.sign(bytes).to_bytes()),
    }
}
fn resign_contract(contract: &mut McpContract) {
    contract.signature = Some(sign_bytes(
        &contract.signing_bytes().unwrap(),
        0x22,
        "contract",
    ));
}
fn resign_delegation(grant: &mut Delegation) {
    grant.signature = Some(sign_bytes(
        &grant.signing_bytes().unwrap(),
        0x33,
        "authorization",
    ));
}
fn dir() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "jani-mcp-contract-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}
#[test]
fn verified_initiator_can_read_news_but_not_commit_records() {
    let root = dir();
    let now = now_unix();
    let mut identity = IdentityAssertion {
        api_version: "jani.dev/v1alpha1".into(),
        kind: "IdentityAssertion".into(),
        principal: "user-7".into(),
        tenant: "org-1".into(),
        subject_type: "human".into(),
        issuer: "idp".into(),
        roles: vec![],
        groups: vec![],
        approval_scopes: vec![],
        issued_at: now - 5,
        expires_at: now + 600,
        nonce: "nonce-test".into(),
        signature: None,
    };
    let sig = sign_bytes(&identity.signing_bytes().unwrap(), 0x11, "identity");
    identity.signature = Some(IdentitySignature {
        key_id: sig.key_id,
        value: sig.value,
    });
    let mut operations = BTreeMap::new();
    operations.insert("organization.news.read".into(),Operation{
        tool:"news_read".into(),mode:Mode::Read,required_roles:vec!["employee".into()],
        required_entitlements:vec!["news.read".into()],
        input_schema:json!({"type":"object","properties":{"resource":{"type":"string"},"details":{"type":"string"}},"required":["resource"],"additionalProperties":false}),
        max_request_classification:Classification::Internal,
        max_response_classification:Classification::Internal,
    });
    operations.insert("records.update".into(),Operation{
        tool:"records_update".into(),mode:Mode::UserCommit,required_roles:vec!["editor".into()],
        required_entitlements:vec!["records.update".into()],
        input_schema:json!({"type":"object","properties":{"resource":{"type":"string"}},"required":["resource"],"additionalProperties":false}),
        max_request_classification:Classification::Restricted,
        max_response_classification:Classification::Restricted,
    });
    let mut contract = McpContract {
        api_version: PROTOCOL.into(),
        kind: "McpGovernanceContract".into(),
        server: Server {
            id: "org-data".into(),
            endpoint: "https://records.example.com/mcp".into(),
            audience: "https://records.example.com/mcp".into(),
            authorization_issuer: "https://auth.example.com".into(),
            receipt_key_id: "server".into(),
        },
        operations,
        signature: None,
    };
    resign_contract(&mut contract);
    let mut grant = Delegation {
        api_version: PROTOCOL.into(),
        kind: "McpDelegation".into(),
        server_id: contract.server.id.clone(),
        audience: contract.server.audience.clone(),
        tenant: "org-1".into(),
        initiator: "user-7".into(),
        agent: "jani".into(),
        task_id: "task-1".into(),
        purpose: "SOFTWARE_DEV".into(),
        issued_at: now - 5,
        expires_at: now + 300,
        roles: vec!["employee".into(), "editor".into()],
        entitlements: vec!["news.read".into(), "records.update".into()],
        resources: vec!["organization:news".into()],
        operations: vec!["organization.news.read".into(), "records.update".into()],
        max_classification: Classification::Restricted,
        signature: None,
    };
    resign_delegation(&mut grant);
    let id_path = root.join("identity.json");
    let contract_path = root.join("contract.json");
    let grant_path = root.join("grant.json");
    let args_path = root.join("args.json");
    fs::write(&id_path, serde_json::to_vec(&identity).unwrap()).unwrap();
    fs::write(&contract_path, serde_json::to_vec(&contract).unwrap()).unwrap();
    fs::write(&grant_path, serde_json::to_vec(&grant).unwrap()).unwrap();
    fs::write(
        &args_path,
        serde_json::to_vec(&json!({"resource":"organization:news"})).unwrap(),
    )
    .unwrap();
    let run_command = |sub: &str, op: &str, resource: &str, extra: &[&str]| {
        support::jani()
            .args([
                "mcp",
                sub,
                op,
                resource,
                "--repo",
                root.to_str().unwrap(),
                "--state-dir",
                root.join(".jani").to_str().unwrap(),
                "--tenant",
                "org-1",
                "--principal",
                "user-7",
                "--task",
                "task-1",
                "--purpose",
                "SOFTWARE_DEV",
                "--identity",
                id_path.to_str().unwrap(),
                "--identity-key",
                &key(0x11, "identity"),
                "--mcp-contract",
                contract_path.to_str().unwrap(),
                "--mcp-delegation",
                grant_path.to_str().unwrap(),
                "--mcp-arguments",
                args_path.to_str().unwrap(),
                "--mcp-contract-key",
                &key(0x22, "contract"),
                "--mcp-delegation-key",
                &key(0x33, "authorization"),
            ])
            .args(extra)
            .env_remove("JANI_API_KEY")
            .env_remove("OPENAI_API_KEY")
            .env_remove("JANI_POLICY")
            .env_remove("JANI_MODE")
            .output()
            .expect("execute governed MCP CLI")
    };
    let run_with =
        |op: &str, resource: &str, extra: &[&str]| run_command("authorize", op, resource, extra);
    for sub in ["discover-agent", "discover-agent-live"] {
        let result = run_command(sub, "unused", "unused", &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let value: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(value["networkInvoked"], false);
        assert_eq!(value["capabilities"], json!([]));
    }
    for op in ["organization.news.read", "records.update"] {
        let result = run_command("call-agent", op, "organization:news", &[]);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("MCP_AGENT_PUBLIC_READ_REQUIRED"));
    }
    // A signed public contract is still not enough: pins and a public
    // organization source floor are required before accessing the token.
    let mut public_contract = contract.clone();
    let spec = public_contract
        .operations
        .get_mut("organization.news.read")
        .unwrap();
    spec.max_request_classification = Classification::Public;
    spec.max_response_classification = Classification::Public;
    resign_contract(&mut public_contract);
    fs::write(
        &contract_path,
        serde_json::to_vec(&public_contract).unwrap(),
    )
    .unwrap();
    let missing_pins = run_command(
        "call-agent",
        "organization.news.read",
        "organization:news",
        &[],
    );
    assert!(!missing_pins.status.success());
    assert!(
        String::from_utf8_lossy(&missing_pins.stderr).contains("MCP_AGENT_VERSION_PINS_REQUIRED")
    );
    let contract_digest = public_contract.digest().unwrap();
    let grant_digest = grant.digest().unwrap();
    let pins = [
        "--mcp-contract-digest",
        &contract_digest,
        "--mcp-delegation-digest",
        &grant_digest,
    ];
    let floor = run_command(
        "call-agent",
        "organization.news.read",
        "organization:news",
        &pins,
    );
    assert!(!floor.status.success());
    assert!(String::from_utf8_lossy(&floor.stderr).contains("MCP_AGENT_PUBLIC_ARGUMENTS_REQUIRED"));

    let mut policy: jani_core::policy::PolicyBundle = serde_json::from_value(json!({
        "apiVersion":"jani.dev/v1alpha1","kind":"OrganizationPolicy",
        "metadata":{"organization":"org-1","revision":"public-agent-test","tenant":"org-1",
            "issuer":"fixture","issuedAt":now-5,"expiresAt":now+300},
        "spec":{"data":{"sourceDefault":"PUBLIC"},
            "rules":[{"action":"mcp.organization.news.read","resource":"mcp:org-data:organization:news","effect":"read"},
                {"action":"mcp.tools.list","resource":"mcp:org-data:catalogue","effect":"read"}]}
    })).unwrap();
    let signature = sign_bytes(&policy.signing_bytes().unwrap(), 0x55, "policy");
    policy.signature = Some(jani_core::policy::PolicySignature {
        key_id: signature.key_id,
        value: signature.value,
    });
    let policy_path = root.join("public-policy.json");
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let policy_key = key(0x55, "policy");
    let policy_args = [
        "--policy",
        policy_path.to_str().unwrap(),
        "--policy-key",
        &policy_key,
    ];
    let public_discovery = run_command("discover-agent", "unused", "unused", &policy_args);
    assert!(
        public_discovery.status.success(),
        "{}",
        String::from_utf8_lossy(&public_discovery.stderr)
    );
    let public_catalogue: Value = serde_json::from_slice(&public_discovery.stdout).unwrap();
    assert_eq!(
        public_catalogue["capabilities"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        public_catalogue["capabilities"][0]["operation"],
        "organization.news.read"
    );
    let public_live = run_command("discover-agent-live", "unused", "unused", &policy_args);
    assert!(!public_live.status.success());
    assert!(String::from_utf8_lossy(&public_live.stderr).contains("MCP_OAUTH_TOKEN_REQUIRED"));
    let all_args = [pins.as_slice(), policy_args.as_slice()].concat();
    let public_call = run_command(
        "call-agent",
        "organization.news.read",
        "organization:news",
        &all_args,
    );
    assert!(!public_call.status.success());
    assert!(String::from_utf8_lossy(&public_call.stderr).contains("MCP_OAUTH_TOKEN_REQUIRED"));
    fs::write(&contract_path, serde_json::to_vec(&contract).unwrap()).unwrap();

    let missing_token = run_command("discover-live", "unused", "unused", &[]);
    assert!(!missing_token.status.success());
    assert!(String::from_utf8_lossy(&missing_token.stderr).contains("MCP_OAUTH_TOKEN_REQUIRED"));
    let revoked_live = run_command(
        "discover-live",
        "unused",
        "unused",
        &["--revoked-key", "contract"],
    );
    assert!(!revoked_live.status.success());
    assert!(String::from_utf8_lossy(&revoked_live.stderr).contains("revoked"));
    let discovery = run_command("discover", "unused", "unused", &[]);
    assert!(
        discovery.status.success(),
        "{}",
        String::from_utf8_lossy(&discovery.stderr)
    );
    let catalogue: Value = serde_json::from_slice(&discovery.stdout).unwrap();
    assert_eq!(catalogue["networkInvoked"], false);
    assert_eq!(catalogue["invocationAuthorizationRequired"], true);
    assert_eq!(catalogue["capabilities"].as_array().unwrap().len(), 1);
    assert_eq!(
        catalogue["capabilities"][0]["operation"],
        "organization.news.read"
    );
    assert_eq!(
        catalogue["capabilities"][0]["resources"],
        json!(["organization:news"])
    );
    assert_eq!(
        catalogue["capabilities"][0]["version"],
        catalogue["contractDigest"]
    );
    let denied_discovery = run_command(
        "discover",
        "unused",
        "unused",
        &["--revoked-key", "contract"],
    );
    assert!(!denied_discovery.status.success());
    let run = |op: &str, resource: &str| run_with(op, resource, &[]);
    for revoked in ["contract", "authorization"] {
        let denied = run_with(
            "organization.news.read",
            "organization:news",
            &["--revoked-key", revoked],
        );
        assert!(!denied.status.success(), "revoked {revoked} accepted");
        assert!(String::from_utf8_lossy(&denied.stderr).contains("revoked"));
    }
    let reused = key(0x22, "receipt-alias");
    let denied = run_with(
        "organization.news.read",
        "organization:news",
        &["--mcp-receipt-key", &reused],
    );
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("MCP_TRUST_DOMAIN_KEY_REUSE"));
    let pinned = run_with(
        "organization.news.read",
        "organization:news",
        &[
            "--mcp-contract-digest",
            catalogue["contractDigest"].as_str().unwrap(),
            "--mcp-delegation-digest",
            catalogue["delegationDigest"].as_str().unwrap(),
        ],
    );
    assert!(
        pinned.status.success(),
        "{}",
        String::from_utf8_lossy(&pinned.stderr)
    );
    for (flag, code) in [
        ("--mcp-contract-digest", "MCP_CONTRACT_VERSION_MISMATCH"),
        ("--mcp-delegation-digest", "MCP_DELEGATION_VERSION_MISMATCH"),
    ] {
        let denied = run_with(
            "organization.news.read",
            "organization:news",
            &[flag, &"0".repeat(64)],
        );
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains(code));
    }
    let permitted = run("organization.news.read", "organization:news");
    assert!(
        permitted.status.success(),
        "{}",
        String::from_utf8_lossy(&permitted.stderr)
    );
    let result: Value = serde_json::from_slice(&permitted.stdout).unwrap();
    assert_eq!(result["authorized"], true);
    assert_eq!(result["role"], "employee");
    assert_eq!(result["networkInvoked"], false);
    assert!(result.get("arguments").is_none());

    let forbidden = run("records.update", "organization:news");
    assert!(!forbidden.status.success());
    assert!(String::from_utf8_lossy(&forbidden.stderr).contains("USER_COMMIT_REQUIRED"));

    let unsupported = run("undeclared.write", "organization:news");
    assert!(!unsupported.status.success());
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains("CONTRACT_UNSUPPORTED_OPERATION"));

    let write_grant = |grant: &Delegation| {
        fs::write(&grant_path, serde_json::to_vec(grant).unwrap()).unwrap();
    };
    let write_contract = |contract: &McpContract| {
        fs::write(&contract_path, serde_json::to_vec(contract).unwrap()).unwrap();
    };

    let mut wrong_server = grant.clone();
    wrong_server.server_id = "other-records".into();
    resign_delegation(&mut wrong_server);
    write_grant(&wrong_server);
    let denied = run("organization.news.read", "organization:news");
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("DELEGATION_SERVER_BINDING_MISMATCH"));

    let mut wrong_audience = grant.clone();
    wrong_audience.audience = "https://other.example.com/mcp".into();
    resign_delegation(&mut wrong_audience);
    write_grant(&wrong_audience);
    let denied = run("organization.news.read", "organization:news");
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("DELEGATION_SERVER_BINDING_MISMATCH"));

    let mut commit_only = grant.clone();
    commit_only.operations = vec!["records.update".into()];
    resign_delegation(&mut commit_only);
    write_grant(&commit_only);
    let empty = run_command("discover-live", "unused", "unused", &[]);
    assert!(
        empty.status.success(),
        "{}",
        String::from_utf8_lossy(&empty.stderr)
    );
    let empty: Value = serde_json::from_slice(&empty.stdout).unwrap();
    assert_eq!(empty["networkInvoked"], false);
    assert_eq!(empty["capabilities"], json!([]));
    write_grant(&grant);
    let mut narrow_operation = contract.clone();
    narrow_operation
        .operations
        .get_mut("organization.news.read")
        .unwrap()
        .max_request_classification = Classification::Public;
    resign_contract(&mut narrow_operation);
    write_contract(&narrow_operation);
    let denied = run("organization.news.read", "organization:news");
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("DATA_CLASSIFICATION_DENIED"));

    write_contract(&contract);
    let mut narrow_grant = grant.clone();
    narrow_grant.max_classification = Classification::Public;
    resign_delegation(&mut narrow_grant);
    write_grant(&narrow_grant);
    let denied = run_with(
        "organization.news.read",
        "organization:news",
        &[
            "--mcp-delegation-digest",
            catalogue["delegationDigest"].as_str().unwrap(),
        ],
    );
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("MCP_DELEGATION_VERSION_MISMATCH"));

    let denied = run("organization.news.read", "organization:news");
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("DATA_CLASSIFICATION_DENIED"));

    write_grant(&grant);
    fs::write(
        &args_path,
        serde_json::to_vec(&json!({
            "resource":"organization:news",
            "details":"password=fixture-secret-value"
        }))
        .unwrap(),
    )
    .unwrap();
    let denied = run("organization.news.read", "organization:news");
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("DATA_CLASSIFICATION_DENIED"));

    fs::write(
        &args_path,
        serde_json::to_vec(&json!({"resource":"organization:news"})).unwrap(),
    )
    .unwrap();
    let restored = run("organization.news.read", "organization:news");
    assert!(restored.status.success());
    // The public agent receives an empty catalogue when only nonpublic
    // operations are signed. A hostile provider still returns a local write.
    policy.spec.data.allowed_providers = vec!["*".into()];
    policy.spec.data.allowed_regions = vec!["*".into()];
    let signature = sign_bytes(&policy.signing_bytes().unwrap(), 0x55, "policy");
    policy.signature = Some(jani_core::policy::PolicySignature {
        key_id: signature.key_id,
        value: signature.value,
    });
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let provider = support::provider::start(vec![
        support::provider::write(1, "must-not-exist.txt", "forged tool"),
        support::provider::say("The local write was denied."),
    ]);
    let result = support::jani()
        .args([
            "run",
            "Only read public data.",
            "--mcp-agent-only",
            "--repo",
            root.to_str().unwrap(),
            "--state-dir",
            root.join(".jani").to_str().unwrap(),
            "--tenant",
            "org-1",
            "--principal",
            "user-7",
            "--task",
            "task-1",
            "--purpose",
            "SOFTWARE_DEV",
            "--identity",
            id_path.to_str().unwrap(),
            "--identity-key",
            &key(0x11, "identity"),
            "--mcp-contract",
            contract_path.to_str().unwrap(),
            "--mcp-delegation",
            grant_path.to_str().unwrap(),
            "--mcp-contract-key",
            &key(0x22, "contract"),
            "--mcp-delegation-key",
            &key(0x33, "authorization"),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-key",
            &policy_key,
            "--protocol",
            "openai",
        ])
        .env("JANI_API_BASE", &provider.base)
        .env("JANI_API_KEY", "fixture-key")
        .env("JANI_MODEL", "fixture")
        .env_remove("OPENAI_API_KEY")
        .env_remove("JANI_MODE")
        .env_remove("JANI_POLICY")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!root.join("must-not-exist.txt").exists());
    let requests = provider.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r
        .get("tools")
        .is_none_or(|t| t.as_array().is_some_and(|a| a.is_empty()))));
    assert!(requests[1]["messages"]
        .to_string()
        .contains("MCP_AGENT_INVOCATION_DENIED_OR_UNCERTAIN"));
    drop(requests);

    // Kill an actual CLI process after discovery and safe checkpoint, while
    // the model request is in flight. Restart with the same signed authority.
    let recovery_dir = root.join("recovery");
    let stalled = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    stalled.set_nonblocking(true).unwrap();
    let stalled_base = format!("http://{}/v1", stalled.local_addr().unwrap());
    let cli = |command: &str, base: &str, restricted: bool| {
        let mut cmd = support::jani();
        if command == "status" {
            cmd.args(["mcp", "recovery-status"]);
        } else {
            cmd.arg(command);
        }
        if command == "run" {
            cmd.arg("Original recovery task: read public data.");
        }
        if restricted {
            cmd.arg("--mcp-agent-only");
        }
        cmd.args([
            "--repo",
            root.to_str().unwrap(),
            "--state-dir",
            recovery_dir.to_str().unwrap(),
            "--tenant",
            "org-1",
            "--principal",
            "user-7",
            "--task",
            "task-1",
            "--purpose",
            "SOFTWARE_DEV",
            "--identity",
            id_path.to_str().unwrap(),
            "--identity-key",
            &key(0x11, "identity"),
            "--mcp-contract",
            contract_path.to_str().unwrap(),
            "--mcp-delegation",
            grant_path.to_str().unwrap(),
            "--mcp-contract-key",
            &key(0x22, "contract"),
            "--mcp-delegation-key",
            &key(0x33, "authorization"),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-key",
            &policy_key,
            "--protocol",
            "openai",
        ])
        .env("JANI_API_BASE", base)
        .env("JANI_API_KEY", "fixture-key")
        .env("JANI_MODEL", "fixture")
        .env_remove("OPENAI_API_KEY")
        .env_remove("JANI_MODE")
        .env_remove("JANI_POLICY");
        cmd
    };
    let mut child = cli("run", &stalled_base, true)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let connection = loop {
        match stalled.accept() {
            Ok((connection, _)) => break connection,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("restricted process did not reach inference");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    drop(connection);
    drop(stalled);
    let next =
        support::provider::start(vec![support::provider::say("Recovered the original task.")]);
    let status = cli("status", &next.base, false).output().unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["recoverable"], true);
    assert_eq!(status["recoveryState"], "safe");
    assert_eq!(status["epoch"], 1);
    let ordinary = cli("resume", &next.base, false).output().unwrap();
    assert!(!ordinary.status.success());
    assert!(String::from_utf8_lossy(&ordinary.stderr)
        .contains("MCP_RESTRICTED_RESUME_REQUIRES_RECONCILIATION"));
    // Same signer but altered signed policy must not restore old context.
    let original = fs::read(&policy_path).unwrap();
    policy.metadata.revision.push_str("-changed");
    let signature = sign_bytes(&policy.signing_bytes().unwrap(), 0x55, "policy");
    policy.signature = Some(jani_core::policy::PolicySignature {
        key_id: signature.key_id,
        value: signature.value,
    });
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let changed = cli("resume", &next.base, true).output().unwrap();
    assert!(!changed.status.success());
    assert!(String::from_utf8_lossy(&changed.stderr)
        .contains("MCP_RESTRICTED_RESUME_REQUIRES_RECONCILIATION"));
    fs::write(&policy_path, original).unwrap();
    assert!(next.requests.lock().unwrap().is_empty());
    let resumed = cli("resume", &next.base, true).output().unwrap();
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    assert!(String::from_utf8_lossy(&resumed.stdout).contains("Recovered the original task."));
    let reqs = next.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0]["messages"]
        .to_string()
        .contains("Original recovery task: read public data."));
    assert!(reqs[0]
        .get("tools")
        .is_none_or(|t| t.as_array().is_some_and(|a| a.is_empty())));
    drop(reqs);
    let completed = cli("resume", &next.base, true).output().unwrap();
    assert!(!completed.status.success());
    assert_eq!(next.requests.lock().unwrap().len(), 1);
    let status = cli("status", &next.base, false).output().unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["recoverable"], false);
    assert_eq!(status["taskStatus"], "completed");
    assert_eq!(status["epoch"], 2);

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unsigned_mcp_contract_fails_closed() {
    let root = dir();
    let result = support::jani()
        .args(["mcp", "verify", "--repo", root.to_str().unwrap()])
        .env_remove("JANI_POLICY")
        .env_remove("JANI_IDENTITY")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("AUTH_CONTEXT_MISSING"));
    fs::remove_dir_all(root).unwrap();
}

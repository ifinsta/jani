//! Contract conformance from the real Jani CLI without model credentials.
//! Creates short-lived signed fixtures locally; signing keys never enter Jani.
use ed25519_dalek::{Signer, SigningKey};
use jani_core::identity::{IdentityAssertion, IdentitySignature};
use jani_core::types::{now_unix, Classification};
use jani_mcp::{Delegation, McpContract, Mode, Operation, Server, Signature, PROTOCOL};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};

#[cfg(target_os = "linux")]
#[path = "mcp_gateway/live.rs"]
mod live;
#[cfg(target_os = "linux")]
#[path = "support/mcp_tls.rs"]
mod mcp_tls;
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
    let root = std::env::temp_dir().join(jani_core::types::new_id("jani-mcp-contract"));
    fs::create_dir(&root).unwrap();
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

    #[cfg(target_os = "linux")]
    {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::time::{Duration, Instant};
        let supervised_dir = root.join("supervised");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let mut parent = cli("run", &base, true)
            .args([
                "--state-dir",
                supervised_dir.to_str().unwrap(),
                "--mcp-supervise",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let accept = |parent: &mut std::process::Child| loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline || parent.try_wait().unwrap().is_some() {
                        let _ = parent.kill();
                        let _ = parent.wait();
                        panic!("supervisor did not reach inference");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        };
        // Accept and hold the original provider request. This proves the child
        // reached a safe checkpoint before we kill that specific child.
        let first = accept(&mut parent);
        let child_path = format!("/proc/{}/task/{}/children", parent.id(), parent.id());
        let children = fs::read_to_string(child_path).unwrap();
        let pids = children
            .split_whitespace()
            .map(|p| p.parse::<i32>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(pids.len(), 1);
        assert_eq!(unsafe { libc::kill(pids[0], libc::SIGKILL) }, 0);
        drop(first);
        let mut second = accept(&mut parent);
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(second.try_clone().unwrap());
        let mut length = 0;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                }
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let request: Value = serde_json::from_slice(&body).unwrap();
        assert!(request["messages"]
            .to_string()
            .contains("Original recovery task: read public data."));
        let text = support::provider::say("Automatically recovered.").to_string();
        write!(second,"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",text.len()).unwrap();
        drop(second);
        loop {
            if parent.try_wait().unwrap().is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = parent.kill();
                panic!("supervisor did not finish");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = parent.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("Automatically recovered."));
        let result = cli("status", &base, false)
            .args(["--state-dir", supervised_dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let status: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(status["restartAttempts"], 1);
        assert_eq!(status["epoch"], 2);
        assert_eq!(status["taskStatus"], "completed");

        // When the supervisor itself dies, its live child must not stay
        // attached to the stalled model indefinitely.
        let orphan_dir = root.join("supervisor-death");
        let mut parent = cli("run", &base, true)
            .args([
                "--state-dir",
                orphan_dir.to_str().unwrap(),
                "--mcp-supervise",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let first = accept(&mut parent);
        let child_path = format!("/proc/{}/task/{}/children", parent.id(), parent.id());
        let children = fs::read_to_string(child_path).unwrap();
        let pid = children.trim().parse::<i32>().unwrap();
        parent.kill().unwrap();
        parent.wait().unwrap();
        // A terminated orphan may temporarily be a zombie until PID 1 reaps it.
        let proc_path = format!("/proc/{pid}/stat");
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            match fs::read_to_string(&proc_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Ok(stat)
                    if stat
                        .rsplit_once(')')
                        .is_some_and(|(_, tail)| tail.trim_start().starts_with('Z')) =>
                {
                    break
                }
                _ => {}
            }
            if Instant::now() >= end {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                panic!("orphan worker survived supervisor termination");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(first);
        let result = cli("status", &base, false)
            .args(["--state-dir", orphan_dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(result.status.success());
        let status: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(status["restartAttempts"], 0);
        assert_eq!(status["recoveryState"], "safe");
    }

    // Enterprise work contracts cannot widen signed source/delegation/policy
    // scopes, and a model claiming success cannot satisfy a required receipt.
    write_contract(&public_contract);
    let work_path = root.join("enterprise-work.json");
    let enterprise_state = root.join("enterprise-state");
    // The CLI canonicalizes --repo before validating signed workspace bindings.
    // On Windows this can include a verbatim path prefix. Sign the same value.
    let canonical_workspace = root.canonicalize().unwrap().display().to_string();
    let mut work:jani_core::types::WorkContract=serde_json::from_value(json!({
        "apiVersion":"jani.dev/v1alpha1","kind":"WorkContract",
        "metadata":{"tenant":"org-1","principal":"user-7","taskId":"task-1","workspace":canonical_workspace},
        "spec":{"purpose":"SOFTWARE_DEV","dataClassification":"PUBLIC",
            "capabilities":["mcp.tools.list:mcp:org-data:catalogue","mcp.organization.news.read:mcp:org-data:organization:news"],
            "budget":{"maxToolCalls":8,"deadlineSeconds":90},
            "acceptanceChecks":[{"id":"news-observed","kind":"mcp_verified_read","pattern":"mcp.organization.news.read","path":"mcp:org-data:organization:news"}]}
    })).unwrap();
    let pin = |work: &jani_core::types::WorkContract| {
        fs::write(&work_path, serde_json::to_vec(work).unwrap()).unwrap();
        jani_core::types::sha256_hex(&jani_core::crypto::canonical_serialize(work).unwrap())
    };
    let digest = pin(&work);
    let scoped = |sub: &str, base: &str, digest: &str| {
        let mut cmd = if sub == "verify" {
            let mut cmd = support::jani();
            cmd.args([
                "mcp",
                "work-verify",
                "--repo",
                root.to_str().unwrap(),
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
            ]);
            cmd
        } else {
            cli(sub, base, true)
        };
        cmd.args([
            "--mode",
            "enterprise",
            "--contract",
            work_path.to_str().unwrap(),
            "--mcp-work-contract-digest",
            digest,
            "--mcp-receipt-key",
            &key(0x44, "server"),
            "--state-dir",
            enterprise_state.to_str().unwrap(),
        ]);
        cmd
    };
    let provider = support::provider::start(vec![support::provider::say(
        "I completed every required read.",
    )]);
    // A human-approval policy must not be silently converted to permission.
    let rule = policy
        .spec
        .rules
        .iter_mut()
        .find(|r| r.action == "mcp.organization.news.read")
        .unwrap();
    rule.approval = Some("manager".into());
    let signature = sign_bytes(&policy.signing_bytes().unwrap(), 0x55, "policy");
    policy.signature = Some(jani_core::policy::PolicySignature {
        key_id: signature.key_id,
        value: signature.value,
    });
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let bad_pin = scoped("run", &provider.base, &"0".repeat(64))
        .output()
        .unwrap();
    assert!(!bad_pin.status.success());
    assert!(String::from_utf8_lossy(&bad_pin.stderr).contains("MCP_WORK_CONTRACT_DIGEST_MISMATCH"));
    work.spec
        .capabilities
        .push("mcp.records.update:mcp:org-data:organization:news".into());
    let wide = pin(&work);
    let rejected = scoped("run", &provider.base, &wide).output().unwrap();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("MCP_WORK_SOURCE_SCOPE_DENIED"),
        "unexpected denial: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    work.spec.capabilities.pop();
    assert_eq!(pin(&work), digest);
    let result = scoped("run", &provider.base, &digest).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let output = String::from_utf8_lossy(&result.stdout);
    assert!(
        output.contains("Paused: enterprise MCP acceptance has not passed"),
        "{output}"
    );
    assert!(!output.contains("I completed every required read."));
    let store = jani_store::tasks::TaskStore::open(&enterprise_state).unwrap();
    assert_eq!(
        store.load("org-1", "task-1").unwrap().unwrap().status,
        "paused"
    );
    // Release SQLite handles before later subprocesses and Windows cleanup.
    drop(store);
    let result = scoped("verify", &provider.base, &digest).output().unwrap();
    assert!(!result.status.success());
    let evidence: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(evidence["passed"], false);
    assert_eq!(evidence["verifiedReads"], 0);
    assert_eq!(evidence["checks"][0]["passed"], false);
    assert_eq!(evidence["taskStatus"], "paused");
    assert_eq!(provider.requests.lock().unwrap().len(), 1);
    work.spec.budget.max_tool_calls = Some(9);
    let changed = pin(&work);
    let rejected = scoped("resume", &provider.base, &changed).output().unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr)
        .contains("MCP_RESTRICTED_RESUME_REQUIRES_RECONCILIATION"));
    assert_eq!(provider.requests.lock().unwrap().len(), 1);

    // Signed manager assignment is an additional admission ceiling, never
    // a substitute for the signed delegation or approval-required policy.
    use jani_core::mcp_assignment::{
        Context as AssignmentContext, Grant as ManagerGrant, Revocation, SignedGrant,
        SignedRevocation,
    };
    work.spec.budget.max_tool_calls = Some(8);
    assert_eq!(pin(&work), digest);
    let assignment_state = root.join("manager-assignment-state");
    let assignment_path = root.join("assignment.json");
    let revocation_path = root.join("revocation.json");
    let assignment_key = key(0x66, "manager");
    let grant_body = ManagerGrant {
        context: AssignmentContext {
            tenant: "org-1".into(),
            principal: "user-7".into(),
            task_id: "task-1".into(),
            workspace: canonical_workspace.clone(),
            purpose: "SOFTWARE_DEV".into(),
            agent: "jani".into(),
            work_contract_digest: digest.clone(),
            policy_digest: jani_core::types::sha256_hex(&policy.signing_bytes().unwrap()),
            mcp_contract_digest: public_contract.digest().unwrap(),
            delegation_digest: grant.digest().unwrap(),
        },
        manager: "manager-1".into(),
        nonce: "manager-nonce-1".into(),
        prompt_digest: jani_core::types::sha256_hex(b"Original recovery task: read public data."),
        issued_at: now_unix() - 1,
        expires_at: now + 120,
    };
    let signature = sign_bytes(&grant_body.signing_bytes().unwrap(), 0x66, "manager");
    let signed = SignedGrant {
        grant: grant_body,
        key_id: signature.key_id,
        signature: signature.value,
    };
    let write_assignment = |signed: &SignedGrant| {
        fs::write(&assignment_path, serde_json::to_vec(signed).unwrap()).unwrap()
    };
    write_assignment(&signed);
    let assigned = |sub: &str, base: &str| {
        let mut cmd = scoped(sub, base, &digest);
        cmd.args([
            "--state-dir",
            assignment_state.to_str().unwrap(),
            "--mcp-assignment",
            assignment_path.to_str().unwrap(),
            "--mcp-assignment-key",
            &assignment_key,
            "--verifier-key",
            &key(0x77, "independent-verifier"),
        ]);
        cmd
    };
    let provider = support::provider::start(vec![support::provider::say(
        "All assignment work finished.",
    )]);
    let mut tampered = signed.clone();
    tampered.grant.nonce = "other-nonce".into();
    write_assignment(&tampered);
    let rejected = assigned("run", &provider.base).output().unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("MCP_ASSIGNMENT_SIGNATURE_DENIED"));
    let mut wrong_prompt = signed.clone();
    wrong_prompt.grant.prompt_digest = "a".repeat(64);
    wrong_prompt.signature = sign_bytes(
        &wrong_prompt.grant.signing_bytes().unwrap(),
        0x66,
        "manager",
    )
    .value;
    write_assignment(&wrong_prompt);
    let rejected = assigned("run", &provider.base).output().unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("MCP_ASSIGNMENT_PROMPT_MISMATCH"));
    write_assignment(&signed);
    let rejected = assigned("run", &provider.base)
        .args(["--revoked-key", "manager"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    let rejected = assigned("run", &provider.base)
        .args(["--mcp-assignment-key", &key(0x44, "receipt-alias")])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("MCP_ASSIGNMENT_KEY_REUSE"));
    assert!(provider.requests.lock().unwrap().is_empty());
    let result = assigned("run", &provider.base).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout)
        .contains("Paused: enterprise MCP acceptance has not passed"));
    assert_eq!(provider.requests.lock().unwrap().len(), 1);
    let omitted = scoped("resume", &provider.base, &digest)
        .args(["--state-dir", assignment_state.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!omitted.status.success());
    assert!(String::from_utf8_lossy(&omitted.stderr).contains("MCP_ASSIGNMENT_BINDING_MISMATCH"));
    let modified = assigned("resume", &provider.base)
        .arg("Change the assignment.")
        .output()
        .unwrap();
    assert!(!modified.status.success());
    assert!(
        String::from_utf8_lossy(&modified.stderr).contains("MCP_ASSIGNMENT_RESUME_PROMPT_DENIED")
    );
    let result = assigned("verify", &provider.base).output().unwrap();
    assert!(!result.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["passed"],
        false
    );
    let rev = Revocation {
        tenant: "org-1".into(),
        task_id: "task-1".into(),
        assignment_digest: signed.digest().unwrap(),
        issued_at: now_unix(),
    };
    let sig = sign_bytes(&rev.signing_bytes().unwrap(), 0x66, "manager");
    let mut signed_rev = SignedRevocation {
        revocation: rev,
        key_id: sig.key_id,
        signature: sig.value,
    };
    let revoke = || {
        support::jani()
            .args([
                "mcp",
                "assignment-revoke",
                "--repo",
                root.to_str().unwrap(),
                "--state-dir",
                assignment_state.to_str().unwrap(),
                "--tenant",
                "org-1",
                "--task",
                "task-1",
                "--mcp-assignment",
                assignment_path.to_str().unwrap(),
                "--mcp-assignment-key",
                &assignment_key,
                "--mcp-assignment-revocation",
                revocation_path.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    };
    signed_rev.revocation.task_id = "wrong-task".into();
    fs::write(&revocation_path, serde_json::to_vec(&signed_rev).unwrap()).unwrap();
    assert!(!revoke().status.success());
    signed_rev.revocation.task_id = "task-1".into();
    fs::write(&revocation_path, serde_json::to_vec(&signed_rev).unwrap()).unwrap();
    let result = revoke();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["newlyRevoked"],
        true
    );
    let result = revoke();
    assert!(result.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["newlyRevoked"],
        false
    );
    for sub in ["resume", "verify"] {
        let result = assigned(sub, &provider.base).output().unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("MCP_ASSIGNMENT_REVOKED"));
    }
    assert_eq!(provider.requests.lock().unwrap().len(), 1);

    // An independent fixture state directory simulates revocation during
    // inference rather than merely after a paused worker has exited.
    let active_state = root.join("manager-active-state");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    let mut child = assigned("run", &base)
        .args(["--state-dir", active_state.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "assigned worker did not enter inference: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    let result = support::jani()
        .args([
            "mcp",
            "assignment-revoke",
            "--repo",
            root.to_str().unwrap(),
            "--state-dir",
            active_state.to_str().unwrap(),
            "--tenant",
            "org-1",
            "--task",
            "task-1",
            "--mcp-assignment",
            assignment_path.to_str().unwrap(),
            "--mcp-assignment-key",
            &assignment_key,
            "--mcp-assignment-revocation",
            revocation_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    use std::io::{BufRead, BufReader, Read, Write};
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(socket.try_clone().unwrap());
    let mut length = 0;
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse::<usize>().unwrap();
            }
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let text = support::provider::say("This revoked result must never be released.").to_string();
    write!(socket,"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",text.len()).unwrap();
    drop(socket);
    drop(reader);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("revoked worker did not exit");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("MCP_ASSIGNMENT_REVOKED"));
    assert!(!String::from_utf8_lossy(&result.stdout).contains("This revoked result"));
    let store = jani_store::tasks::TaskStore::open(&active_state).unwrap();
    assert_ne!(
        store.load("org-1", "task-1").unwrap().unwrap().status,
        "completed"
    );
    drop(store);

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let profile_dir = root.join("dispatch-profiles");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&profile_dir)
            .unwrap();
        let queue_state = root.join("dispatch-state");
        let queued_provider = support::provider::start(vec![support::provider::say(
            "Model claims success; no receipts.",
        )]);
        let mut command = assigned("run", &queued_provider.base);
        command.args([
            "--state-dir",
            queue_state.to_str().unwrap(),
            "--api-base",
            &queued_provider.base,
            "--model",
            "fixture",
        ]);
        let args: Vec<String> = command
            .get_args()
            .map(|a| a.to_str().unwrap().to_owned())
            .collect();
        let raw = serde_json::to_vec(&json!({"args":args})).unwrap();
        let profile = profile_dir.join("job.json");
        fs::write(&profile, &raw).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).unwrap();
        let controller = |sub: &str| {
            let mut cmd = support::jani();
            cmd.args([
                "mcp",
                sub,
                "--tenant",
                "org-1",
                "--repo",
                root.to_str().unwrap(),
                "--state-dir",
                queue_state.to_str().unwrap(),
                "--mcp-dispatch-dir",
                profile_dir.to_str().unwrap(),
            ])
            .env("JANI_API_KEY", "fixture-key")
            .env_remove("OPENAI_API_KEY")
            .env_remove("JANI_MODE")
            .env_remove("JANI_POLICY");
            cmd
        };
        let result = controller("dispatch-enqueue").arg("job").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stdout).unwrap()["enqueued"],
            true
        );
        let result = controller("dispatch-enqueue").arg("job").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stdout).unwrap()["enqueued"],
            false
        );
        assert!(queued_provider.requests.lock().unwrap().is_empty());
        let denied = command.output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr)
            .contains("MCP_DISPATCH_CLAIM_REQUIRED_OR_STALE"));
        let a = controller("dispatch-once")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let b = controller("dispatch-once").output().unwrap();
        assert!(b.status.success(), "{}", String::from_utf8_lossy(&b.stderr));
        let result = a.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let store = jani_store::tasks::TaskStore::open(&queue_state).unwrap();
        let item = store
            .list_mcp_dispatch("org-1", false)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(item.status, "paused");
        assert_eq!(item.attempt, 1);
        assert_eq!(queued_provider.requests.lock().unwrap().len(), 1);
        assert_eq!(
            store.load("org-1", "task-1").unwrap().unwrap().status,
            "paused"
        );
        let result = controller("dispatch-status").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let value: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(value["items"][0]["status"], "paused");
        assert!(!String::from_utf8_lossy(&result.stdout).contains("Original recovery task"));
        let idle = controller("dispatch-once").output().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&idle.stdout).unwrap()["status"],
            "idle"
        );
        drop(store);
        // Profile byte drift is quarantined before model inference.
        let drift_state = root.join("dispatch-drift-state");
        let mut drift = assigned("run", &queued_provider.base);
        drift.args([
            "--state-dir",
            drift_state.to_str().unwrap(),
            "--api-base",
            &queued_provider.base,
            "--model",
            "fixture",
        ]);
        let args: Vec<String> = drift
            .get_args()
            .map(|a| a.to_str().unwrap().to_owned())
            .collect();
        let profile_raw = serde_json::to_vec(&json!({"args":args})).unwrap();
        fs::write(&profile, &profile_raw).unwrap();
        let drift_controller = |sub: &str| {
            let mut cmd = controller(sub);
            cmd.args(["--state-dir", drift_state.to_str().unwrap()]);
            cmd
        };
        assert!(drift_controller("dispatch-enqueue")
            .arg("job")
            .output()
            .unwrap()
            .status
            .success());
        let mut altered = profile_raw;
        altered.push(b' ');
        fs::write(&profile, &altered).unwrap();
        let result = drift_controller("dispatch-once").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stdout).unwrap()["status"],
            "reconciliation_required"
        );
        assert_eq!(queued_provider.requests.lock().unwrap().len(), 1);

        // Kill the dispatch controller during a real child process's model
        // request. Parent-death fencing must release both worker locks.
        let recovery_state = root.join("dispatch-crash-state");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let mut run = assigned("run", &base);
        run.args([
            "--state-dir",
            recovery_state.to_str().unwrap(),
            "--api-base",
            &base,
            "--model",
            "fixture",
        ]);
        let args: Vec<String> = run
            .get_args()
            .map(|a| a.to_str().unwrap().to_owned())
            .collect();
        fs::write(&profile, serde_json::to_vec(&json!({"args":args})).unwrap()).unwrap();
        let recover_controller = |sub: &str| {
            let mut cmd = controller(sub);
            cmd.args(["--state-dir", recovery_state.to_str().unwrap()]);
            cmd
        };
        assert!(recover_controller("dispatch-enqueue")
            .arg("job")
            .output()
            .unwrap()
            .status
            .success());
        let mut first = recover_controller("dispatch-once")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let first_socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline || first.try_wait().unwrap().is_some()
                    {
                        let _ = first.kill();
                        let _ = first.wait();
                        panic!("dispatch did not enter inference");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        };
        first.kill().unwrap();
        assert!(!first.wait().unwrap().success());
        drop(first_socket);
        let store = jani_store::tasks::TaskStore::open(&recovery_state).unwrap();
        let item = store
            .list_mcp_dispatch("org-1", true)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(item.status, "running");
        assert_eq!(item.attempt, 1);
        assert_eq!(store.load("org-1", "task-1").unwrap().unwrap().epoch, 1);
        drop(store);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let (mut second, mut socket) = loop {
            let mut child = recover_controller("dispatch-once")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let connection = loop {
                match listener.accept() {
                    Ok((socket, _)) => break Some(socket),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if child.try_wait().unwrap().is_some() {
                            break None;
                        }
                        if std::time::Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            panic!("dispatch recovery did not resume inference");
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            if let Some(socket) = connection {
                break (child, socket);
            }
            let result = child.wait_with_output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&result.stdout).unwrap()["status"],
                "idle"
            );
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        let mut length = 0;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse::<usize>().unwrap();
                }
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("Original recovery task: read public data.")
        );
        let reply =
            support::provider::say("Resumed, but no source acceptance evidence.").to_string();
        write!(socket,"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",reply.len()).unwrap();
        drop(socket);
        drop(reader);
        loop {
            if second.try_wait().unwrap().is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = second.kill();
                let _ = second.wait();
                panic!("recovered dispatch did not terminate");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let result = second.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stdout).unwrap()["status"],
            "paused"
        );
        let store = jani_store::tasks::TaskStore::open(&recovery_state).unwrap();
        let item = store
            .list_mcp_dispatch("org-1", false)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(item.attempt, 2);
        assert_eq!(item.status, "paused");
        assert_eq!(store.load("org-1", "task-1").unwrap().unwrap().epoch, 2);
        drop(store);

        // Exercise federated work-contract admission and actual queue launch.
        // The sources require exact approvals; with no approvals supplied no
        // source network request is made. A false model claim must pause.
        let fed_state = root.join("dispatch-federated-state");
        let fed_profile = profile_dir.join("federated.json");
        let manifest_path = root.join("federated-sources.json");
        let fed_work_path = root.join("federated-work.json");
        let fed_assignment_path = root.join("federated-assignment.json");
        let mut members = Vec::new();
        for (id, seed) in [("alpha", 0x81u8), ("beta", 0x91u8)] {
            let mut c = public_contract.clone();
            c.server.id = id.into();
            c.server.endpoint = format!("https://{id}.example.com/mcp");
            c.server.audience = c.server.endpoint.clone();
            c.server.receipt_key_id = format!("{id}-receipt");
            c.signature = Some(sign_bytes(
                &c.signing_bytes().unwrap(),
                seed,
                &format!("{id}-contract"),
            ));
            let mut g = grant.clone();
            g.server_id = id.into();
            g.audience = c.server.audience.clone();
            g.signature = Some(sign_bytes(
                &g.signing_bytes().unwrap(),
                seed + 1,
                &format!("{id}-grant"),
            ));
            let cp = root.join(format!("{id}-federated-contract.json"));
            let gp = root.join(format!("{id}-federated-grant.json"));
            let tp = root.join(format!("{id}-federated-credential"));
            fs::write(&cp, serde_json::to_vec(&c).unwrap()).unwrap();
            fs::write(&gp, serde_json::to_vec(&g).unwrap()).unwrap();
            fs::write(&tp, jani_core::types::new_id(id)).unwrap();
            fs::set_permissions(&tp, fs::Permissions::from_mode(0o600)).unwrap();
            members.push(json!({"id":id,"contract":cp,"contractDigest":c.digest().unwrap(),"delegation":gp,"delegationDigest":g.digest().unwrap(),
                "tokenFile":tp,"contractKeys":[key(seed,&format!("{id}-contract"))],"delegationKeys":[key(seed+1,&format!("{id}-grant"))],
                "receiptKeys":[key(seed+2,&format!("{id}-receipt"))]}));
        }
        let raw = serde_json::to_vec(&json!({"version":1,"sources":members})).unwrap();
        fs::write(&manifest_path, &raw).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        let fed_pin = jani_core::types::sha256_hex(&raw);
        let mut fed_work = work.clone();
        fed_work.spec.capabilities = vec![
            "mcp.organization.news.read:mcp:alpha:organization:news".into(),
            "mcp.organization.news.read:mcp:beta:organization:news".into(),
        ];
        fed_work.spec.acceptance_checks[0].path = Some("mcp:alpha:organization:news".into());
        let mut beta_check = fed_work.spec.acceptance_checks[0].clone();
        beta_check.id = "beta-read".into();
        beta_check.path = Some("mcp:beta:organization:news".into());
        fed_work.spec.acceptance_checks.push(beta_check);
        fs::write(&fed_work_path, serde_json::to_vec(&fed_work).unwrap()).unwrap();
        let fed_work_pin = jani_core::types::sha256_hex(
            &jani_core::crypto::canonical_serialize(&fed_work).unwrap(),
        );
        let fed_provider = support::provider::start(vec![support::provider::say(
            "Both sources completed, allegedly.",
        )]);
        let mut base_args = vec![
            "--repo".to_owned(),
            root.display().to_string(),
            "--state-dir".into(),
            fed_state.display().to_string(),
            "--tenant".into(),
            "org-1".into(),
            "--principal".into(),
            "user-7".into(),
            "--task".into(),
            "task-1".into(),
            "--purpose".into(),
            "SOFTWARE_DEV".into(),
            "--mode".into(),
            "enterprise".into(),
            "--identity".into(),
            id_path.display().to_string(),
            "--identity-key".into(),
            key(0x11, "identity"),
            "--policy".into(),
            policy_path.display().to_string(),
            "--policy-key".into(),
            policy_key.clone(),
            "--contract".into(),
            fed_work_path.display().to_string(),
            "--mcp-work-contract-digest".into(),
            fed_work_pin.clone(),
            "--mcp-federation".into(),
            manifest_path.display().to_string(),
            "--mcp-federation-digest".into(),
            fed_pin.clone(),
            "--api-base".into(),
            fed_provider.base.clone(),
            "--model".into(),
            "fixture".into(),
            "--protocol".into(),
            "openai".into(),
        ];
        let verify = support::jani()
            .args(["mcp", "federation-verify"])
            .args(&base_args)
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "{}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let pins: Value = serde_json::from_slice(&verify.stdout).unwrap();
        let mut manager = signed.clone();
        manager.grant.context.work_contract_digest = fed_work_pin;
        manager.grant.context.mcp_contract_digest =
            pins["contractSetDigest"].as_str().unwrap().into();
        manager.grant.context.delegation_digest =
            pins["delegationSetDigest"].as_str().unwrap().into();
        manager.grant.nonce = "federated-dispatch-nonce".into();
        manager.signature =
            sign_bytes(&manager.grant.signing_bytes().unwrap(), 0x66, "manager").value;
        fs::write(&fed_assignment_path, serde_json::to_vec(&manager).unwrap()).unwrap();
        base_args.extend([
            "--mcp-assignment".into(),
            fed_assignment_path.display().to_string(),
            "--mcp-assignment-key".into(),
            assignment_key.clone(),
            "--verifier-key".into(),
            key(0x77, "independent-verifier"),
        ]);
        let mut run_args = vec![
            "run".to_owned(),
            "Original recovery task: read public data.".into(),
            "--mcp-agent-only".into(),
        ];
        run_args.extend(base_args.clone());
        fs::write(
            &fed_profile,
            serde_json::to_vec(&json!({"args":run_args})).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&fed_profile, fs::Permissions::from_mode(0o600)).unwrap();
        let fed_controller = |sub: &str| {
            let mut cmd = controller(sub);
            cmd.args(["--state-dir", fed_state.to_str().unwrap()]);
            cmd
        };
        let enqueued = fed_controller("dispatch-enqueue")
            .arg("federated")
            .output()
            .unwrap();
        assert!(
            enqueued.status.success(),
            "{}",
            String::from_utf8_lossy(&enqueued.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&enqueued.stdout).unwrap()["enqueued"],
            true
        );
        let run = fed_controller("dispatch-once").output().unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&run.stdout).unwrap()["status"],
            "paused"
        );
        let store = jani_store::tasks::TaskStore::open(&fed_state).unwrap();
        assert_eq!(
            store.list_mcp_dispatch("org-1", false).unwrap()[0].attempt,
            1
        );
        assert_eq!(
            store.load("org-1", "task-1").unwrap().unwrap().status,
            "paused"
        );
        assert_eq!(fed_provider.requests.lock().unwrap().len(), 1);
        let result = support::jani()
            .args(["mcp", "work-verify"])
            .args(&base_args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        let evidence: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(evidence["checks"].as_array().unwrap().len(), 2);
        assert_eq!(evidence["verifiedReads"], 0);
        assert_eq!(evidence["passed"], false);
    }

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

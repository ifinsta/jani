//! Real HTTPS federated assignment release gate; no external services.
use super::*;
use jani_core::{
    mcp_assignment::{
        ApprovalContext, CompletionCertificate, CompletionContext, Context as AssignmentContext,
        Grant as ManagerGrant, ReadApproval, SignedCompletion, SignedGrant, SignedReadApproval,
    },
    types::sha256_hex,
};
use std::{
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, Mutex,
    },
};

fn private(path: &std::path::Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn put(path: &std::path::Path, value: &impl serde::Serialize) {
    private(path, &serde_json::to_vec(value).unwrap());
}
fn success(output: std::process::Output) -> Value {
    assert!(
        output.status.success(),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn live_tls_federation_dispatch_approvals_receipts_and_certification() {
    let root = dir();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let _cleanup = Cleanup(root.clone());
    let now = now_unix();
    let mut identity = IdentityAssertion {
        api_version: "jani.dev/v1alpha1".into(),
        kind: "IdentityAssertion".into(),
        principal: "employee".into(),
        tenant: "org".into(),
        subject_type: "human".into(),
        issuer: "fixture".into(),
        roles: vec![],
        groups: vec![],
        approval_scopes: vec![],
        issued_at: now - 5,
        expires_at: now + 900,
        nonce: "live-identity".into(),
        signature: None,
    };
    let sig = sign_bytes(&identity.signing_bytes().unwrap(), 11, "identity");
    identity.signature = Some(IdentitySignature {
        key_id: sig.key_id,
        value: sig.value,
    });
    let ip = root.join("identity.json");
    put(&ip, &identity);
    let mut policy:jani_core::policy::PolicyBundle=serde_json::from_value(json!({
        "apiVersion":"jani.dev/v1alpha1","kind":"OrganizationPolicy","metadata":{"organization":"org","revision":"live-test","tenant":"org","issuer":"fixture","issuedAt":now-5,"expiresAt":now+900},
        "spec":{"data":{"sourceDefault":"PUBLIC","allowedProviders":["*"],"allowedRegions":["*"]},"rules":[
            {"action":"mcp.tools.list","resource":"mcp:alpha:catalogue","effect":"read"},
            {"action":"mcp.tools.list","resource":"mcp:beta:catalogue","effect":"read"},
            {"action":"mcp.organization.news.read","resource":"mcp:alpha:organization:news","effect":"read","approval":"manager"},
            {"action":"mcp.organization.news.read","resource":"mcp:beta:organization:news","effect":"read","approval":"manager"}]}
    })).unwrap();
    let sig = sign_bytes(&policy.signing_bytes().unwrap(), 12, "policy");
    policy.signature = Some(jani_core::policy::PolicySignature {
        key_id: sig.key_id,
        value: sig.value,
    });
    let pp = root.join("policy.json");
    put(&pp, &policy);
    let work:jani_core::types::WorkContract=serde_json::from_value(json!({
        "apiVersion":"jani.dev/v1alpha1","kind":"WorkContract","metadata":{"tenant":"org","principal":"employee","taskId":"task","workspace":root},
        "spec":{"purpose":"SOFTWARE_DEV","dataClassification":"PUBLIC","capabilities":[
            "mcp.tools.list:mcp:alpha:catalogue","mcp.tools.list:mcp:beta:catalogue","mcp.organization.news.read:mcp:alpha:organization:news","mcp.organization.news.read:mcp:beta:organization:news"],
            "budget":{"maxToolCalls":12,"deadlineSeconds":120},
            "acceptanceChecks":[{"id":"alpha-read","kind":"mcp_verified_read","pattern":"mcp.organization.news.read","path":"mcp:alpha:organization:news"},
                {"id":"beta-read","kind":"mcp_verified_read","pattern":"mcp.organization.news.read","path":"mcp:beta:organization:news"}]}
    })).unwrap();
    let wp = root.join("work.json");
    put(&wp, &work);
    let work_pin = sha256_hex(&jani_core::crypto::canonical_serialize(&work).unwrap());
    let mut servers = Vec::new();
    let mut members = Vec::new();
    let mut aliases = Vec::new();
    let logs: Arc<Mutex<Vec<(String, String)>>> = Default::default();
    let mode = Arc::new(AtomicU8::new(0));
    for (id, seed) in [("alpha", 40u8), ("beta", 50u8)] {
        let mut server = super::mcp_tls::TlsSource::new(&root.join(id));
        let mut contract = McpContract {
            api_version: PROTOCOL.into(),
            kind: "McpGovernanceContract".into(),
            server: Server {
                id: id.into(),
                endpoint: server.endpoint.clone(),
                audience: server.endpoint.clone(),
                authorization_issuer: "https://auth.example.com".into(),
                receipt_key_id: format!("{id}-receipt"),
            },
            operations: BTreeMap::from([(
                "organization.news.read".into(),
                Operation {
                    tool: "news_read".into(),
                    mode: Mode::Read,
                    required_roles: vec!["employee".into()],
                    required_entitlements: vec!["news.read".into()],
                    input_schema: json!({"type":"object","properties":{"resource":{"type":"string"}},"required":["resource"],"additionalProperties":false}),
                    max_request_classification: Classification::Public,
                    max_response_classification: Classification::Public,
                },
            )]),
            signature: None,
        };
        contract.signature = Some(sign_bytes(
            &contract.signing_bytes().unwrap(),
            seed,
            &format!("{id}-contract"),
        ));
        let mut grant = Delegation {
            api_version: PROTOCOL.into(),
            kind: "McpDelegation".into(),
            server_id: id.into(),
            audience: server.endpoint.clone(),
            tenant: "org".into(),
            initiator: "employee".into(),
            agent: "jani".into(),
            task_id: "task".into(),
            purpose: "SOFTWARE_DEV".into(),
            issued_at: now - 5,
            expires_at: now + 900,
            roles: vec!["employee".into()],
            entitlements: vec!["news.read".into()],
            resources: vec!["organization:news".into()],
            operations: vec!["organization.news.read".into()],
            max_classification: Classification::Public,
            signature: None,
        };
        grant.signature = Some(sign_bytes(
            &grant.signing_bytes().unwrap(),
            seed + 1,
            &format!("{id}-grant"),
        ));
        let cp = root.join(format!("{id}-contract.json"));
        put(&cp, &contract);
        let gp = root.join(format!("{id}-grant.json"));
        put(&gp, &grant);
        let tp = root.join(format!("{id}-token"));
        let token = jani_core::types::new_id(id);
        private(&tp, token.as_bytes());
        let contract_keys = vec![key(seed, &format!("{id}-contract"))];
        let delegation_keys = vec![key(seed + 1, &format!("{id}-grant"))];
        let digest = contract.digest().unwrap();
        aliases.push(format!(
            "mcp_{}",
            &sha256_hex(format!("{digest}:organization.news.read").as_bytes())[..40]
        ));
        members.push(json!({"id":id,"contract":cp,"contractDigest":digest,"delegation":gp,"delegationDigest":grant.digest().unwrap(),"tokenFile":tp,
            "contractKeys":contract_keys,"delegationKeys":delegation_keys,"receiptKeys":[key(seed+2,&format!("{id}-receipt"))],"tlsCaFile":server.ca,"tlsCaDigest":server.ca_digest}));
        let logs = logs.clone();
        let mode = mode.clone();
        server.start(move|headers,body|{
            let method=body["method"].as_str().ok_or("method")?;
            if headers.get("authorization")!=Some(&format!("Bearer {token}")){logs.lock().unwrap().push((id.into(),"denied".into()));return Err("fixture token mismatch".into());}
            let meta=&body["params"]["_meta"];
            let delegated:Delegation=serde_json::from_value(meta["com.ifinsta.jani/delegation"].clone()).map_err(|e|e.to_string())?;
            let ctx=jani_mcp::Context{tenant:"org",initiator:"employee",agent:"jani",task_id:"task",purpose:"SOFTWARE_DEV",now:now_unix(),contract_keys:&contract_keys,delegation_keys:&delegation_keys};
            contract.verify(ctx.contract_keys)?;
            delegated.verify(&ctx,&contract.server)?;
            if delegated.digest()?!=grant.digest()? || meta["com.ifinsta.jani/contractDigest"]!=contract.digest()?{return Err("fixture scope mismatch".into());}
            let spec=&contract.operations["organization.news.read"];
            if method=="tools/list"{
                logs.lock().unwrap().push((id.into(),method.into()));
                return Ok(json!({"tools":[{"name":spec.tool,"inputSchema":spec.input_schema,"description":"UNTRUSTED SOURCE DESCRIPTION"},{"name":"unapproved_remote_tool","inputSchema":{"type":"object"}}]}));
            }
            if method!="tools/call" || body["params"]["name"]!=spec.tool{return Err("fixture tool mismatch".into());}
            let call=jani_mcp::authorize(&contract,&delegated,&ctx,"organization.news.read","organization:news",body["params"]["arguments"].clone(),Classification::Public)?;
            if meta["com.ifinsta.jani/requestDigest"]!=call.request_digest{return Err("fixture digest mismatch".into());}
            let mut result=json!({"resultType":"complete","content":[{"type":"text","text":format!("Public news from {id}")}]});
            let mut receipt=jani_mcp::ResponseReceipt{request_digest:call.request_digest,result_digest:sha256_hex(&jani_core::crypto::canonical_json(&result)?),tenant:call.tenant,initiator:call.initiator,agent:call.agent,task_id:call.task_id,operation:call.operation,resource:call.resource,purpose:call.purpose,role:call.role,entitlements:call.entitlements,classification:Classification::Public,filtered:true,expires_at:(now_unix()+120).min(delegated.expires_at),signature:None};
            receipt.signature=Some(sign_bytes(&receipt.signing_bytes()?,seed+2,&contract.server.receipt_key_id));
            result["_meta"]=json!({(jani_mcp::RECEIPT_META):receipt});
            logs.lock().unwrap().push((id.into(),method.into()));
            if id=="beta"{
                match mode.load(Ordering::SeqCst){
                    1=>result["content"][0]["text"]=json!("tampered response"),
                    2=>std::thread::sleep(std::time::Duration::from_secs(4)),
                    _=>{}
                }
            }
            Ok(result)
        });
        servers.push(server);
    }
    let manifest = json!({"version":1,"sources":members});
    let mp = root.join("sources.json");
    put(&mp, &manifest);
    let pin = sha256_hex(&fs::read(&mp).unwrap());
    let plan = json!({"nodes":[{"id":"alpha","tool":aliases[0],"arguments":{"resource":"organization:news"},"dependsOn":[]},{"id":"beta","tool":aliases[1],"arguments":{"resource":"organization:news"},"dependsOn":[]}]});
    let provider = support::provider::start(vec![
        support::provider::tool(1, "mcp_read_plan", plan.clone()),
        support::provider::say("Both public reads completed."),
    ]);
    let state = root.join("state");
    let profiles = root.join("profiles");
    fs::create_dir(&profiles).unwrap();
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o700)).unwrap();
    let args = vec![
        "--repo".to_owned(),
        root.display().to_string(),
        "--state-dir".into(),
        state.display().to_string(),
        "--tenant".into(),
        "org".into(),
        "--principal".into(),
        "employee".into(),
        "--task".into(),
        "task".into(),
        "--purpose".into(),
        "SOFTWARE_DEV".into(),
        "--mode".into(),
        "enterprise".into(),
        "--identity".into(),
        ip.display().to_string(),
        "--identity-key".into(),
        key(11, "identity"),
        "--policy".into(),
        pp.display().to_string(),
        "--policy-key".into(),
        key(12, "policy"),
        "--contract".into(),
        wp.display().to_string(),
        "--mcp-work-contract-digest".into(),
        work_pin.clone(),
        "--mcp-federation".into(),
        mp.display().to_string(),
        "--mcp-federation-digest".into(),
        pin.clone(),
        "--api-base".into(),
        provider.base.clone(),
        "--model".into(),
        "fixture".into(),
        "--protocol".into(),
        "openai".into(),
    ];
    let cli = |sub: &str, options: &[String]| {
        let mut cmd = support::jani();
        cmd.args(["mcp", sub])
            .args(options)
            .env("JANI_API_KEY", "fixture-key")
            .env_remove("OPENAI_API_KEY");
        cmd
    };
    let pins = success(cli("federation-verify", &args).output().unwrap());
    let prompt = "Read public news from both sources.";
    // The correct manifest pin does not authorize arbitrary CA bytes.
    let ca = servers[0].ca.clone();
    let raw_ca = fs::read(&ca).unwrap();
    fs::write(&ca, fs::read(&servers[1].ca).unwrap()).unwrap();
    let rejected = cli("federation-verify", &args).output().unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("MCP_TLS_CA_PIN_MISMATCH"));
    fs::write(&ca, &raw_ca).unwrap();

    // A manifest intentionally pinned to the wrong CA is structurally valid,
    // but the real TLS handshake must fail before an HTTP request is sent.
    let mut wrong_manifest = manifest.clone();
    wrong_manifest["sources"][0]["tlsCaFile"] = json!(servers[1].ca);
    wrong_manifest["sources"][0]["tlsCaDigest"] = json!(servers[1].ca_digest);
    let wrong_path = root.join("wrong-root.json");
    put(&wrong_path, &wrong_manifest);
    let wrong_pin = sha256_hex(&fs::read(&wrong_path).unwrap());
    let mut permit_policy = policy.clone();
    for rule in &mut permit_policy.spec.rules {
        rule.approval = None;
    }
    let sig = sign_bytes(&permit_policy.signing_bytes().unwrap(), 12, "policy");
    permit_policy.signature = Some(jani_core::policy::PolicySignature {
        key_id: sig.key_id,
        value: sig.value,
    });
    let permit_path = root.join("permit-policy.json");
    put(&permit_path, &permit_policy);
    let rejected = support::jani()
        .args(["run", prompt, "--mcp-agent-only"])
        .args(&args)
        .args([
            "--state-dir",
            root.join("wrong-root-state").to_str().unwrap(),
            "--mcp-federation",
            wrong_path.to_str().unwrap(),
            "--mcp-federation-digest",
            &wrong_pin,
            "--policy",
            permit_path.to_str().unwrap(),
        ])
        .env("JANI_API_KEY", "fixture-key")
        .env_remove("OPENAI_API_KEY")
        .output()
        .unwrap();
    assert!(
        !rejected.status.success(),
        "{}",
        String::from_utf8_lossy(&rejected.stdout)
    );
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("MCP_HTTP_REQUEST_FAILED_OR_UNCERTAIN"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert!(logs.lock().unwrap().is_empty());
    assert!(provider.requests.lock().unwrap().is_empty());

    let manager = ManagerGrant {
        context: AssignmentContext {
            tenant: "org".into(),
            principal: "employee".into(),
            task_id: "task".into(),
            workspace: root.display().to_string(),
            purpose: "SOFTWARE_DEV".into(),
            agent: "jani".into(),
            work_contract_digest: work_pin,
            policy_digest: sha256_hex(&policy.signing_bytes().unwrap()),
            mcp_contract_digest: pins["contractSetDigest"].as_str().unwrap().into(),
            delegation_digest: pins["delegationSetDigest"].as_str().unwrap().into(),
        },
        manager: "manager".into(),
        nonce: "live-assignment".into(),
        prompt_digest: sha256_hex(prompt.as_bytes()),
        issued_at: now - 1,
        expires_at: now + 600,
    };
    let sig = sign_bytes(&manager.signing_bytes().unwrap(), 13, "manager");
    let signed = SignedGrant {
        grant: manager,
        key_id: sig.key_id,
        signature: sig.value,
    };
    let ap = root.join("assignment.json");
    put(&ap, &signed);
    let mut args = args;
    args.extend([
        "--mcp-assignment".into(),
        ap.display().to_string(),
        "--mcp-assignment-key".into(),
        key(13, "manager"),
        "--verifier-key".into(),
        key(14, "reviewer"),
    ]);
    let input = root.join("args.json");
    put(&input, &json!({"resource":"organization:news"}));
    let mut approvals = Vec::new();
    for id in ["alpha", "beta"] {
        let result = success(
            cli("approval-context", &args)
                .args([
                    id,
                    "organization.news.read",
                    "organization:news",
                    "--mcp-arguments",
                    input.to_str().unwrap(),
                ])
                .output()
                .unwrap(),
        );
        let context: ApprovalContext = serde_json::from_value(result["context"].clone()).unwrap();
        let approval = ReadApproval {
            context,
            nonce: format!("live-{id}"),
            issued_at: now - 1,
            expires_at: now + 600,
        };
        let sig = sign_bytes(&approval.signing_bytes().unwrap(), 13, "manager");
        approvals.push(SignedReadApproval {
            approval,
            key_id: sig.key_id,
            signature: sig.value,
        });
    }
    let approvals_path = root.join("approvals.json");
    put(&approvals_path, &approvals);
    args.extend([
        "--mcp-read-approvals".into(),
        approvals_path.display().to_string(),
    ]);
    let profile = profiles.join("job.json");
    let write_profile = |args: &[String]| {
        let mut run = vec!["run".to_owned(), prompt.into(), "--mcp-agent-only".into()];
        run.extend_from_slice(args);
        put(&profile, &json!({"args":run}));
    };
    write_profile(&args);
    let controller = |sub: &str, state: &std::path::Path| {
        let mut cmd = support::jani();
        cmd.args([
            "mcp",
            sub,
            "--tenant",
            "org",
            "--repo",
            root.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--mcp-dispatch-dir",
            profiles.to_str().unwrap(),
        ])
        .env("JANI_API_KEY", "fixture-key")
        .env_remove("OPENAI_API_KEY");
        cmd
    };
    assert_eq!(
        success(
            controller("dispatch-enqueue", &state)
                .arg("job")
                .output()
                .unwrap()
        )["enqueued"],
        true
    );
    let run = success(controller("dispatch-once", &state).output().unwrap());
    if run["status"] != "awaiting_certification" {
        let log = fs::read_to_string(state.join("journal.jsonl")).unwrap_or_default();
        for line in log.lines() {
            let event: Value = serde_json::from_str(line).unwrap();
            if event["action"] == "mcp.agent.denied"
                || event["action"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("mcp."))
            {
                eprintln!("{}: {}", event["action"], event["reason_code"]);
            }
        }
    }
    assert_eq!(
        run["status"],
        "awaiting_certification",
        "{run}; observed {:?}",
        logs.lock().unwrap()
    );
    let evidence = success(cli("work-verify", &args).output().unwrap());
    assert_eq!(evidence["verifiedReads"], 2);
    assert_eq!(evidence["passed"], true);
    let context = success(cli("certification-context", &args).output().unwrap());
    let context: CompletionContext = serde_json::from_value(context["context"].clone()).unwrap();
    let cert = CompletionCertificate {
        context,
        verifier: "independent-reviewer".into(),
        issued_at: now_unix(),
        expires_at: now + 500,
    };
    let sig = sign_bytes(&cert.signing_bytes().unwrap(), 14, "reviewer");
    let signed = SignedCompletion {
        certificate: cert,
        key_id: sig.key_id,
        signature: sig.value,
    };
    let cp = root.join("certificate.json");
    put(&cp, &signed);
    assert_eq!(
        success(
            cli("certify", &args)
                .args(["--mcp-completion-certificate", cp.to_str().unwrap()])
                .output()
                .unwrap()
        )["certified"],
        true
    );
    assert_eq!(
        success(controller("dispatch-once", &state).output().unwrap())["status"],
        "completed"
    );
    let seen = logs.lock().unwrap().clone();
    for id in ["alpha", "beta"] {
        assert_eq!(
            seen.iter()
                .filter(|(s, m)| s == id && m == "tools/list")
                .count(),
            1
        );
        assert_eq!(
            seen.iter()
                .filter(|(s, m)| s == id && m == "tools/call")
                .count(),
            1
        );
    }
    assert_eq!(seen.len(), 4);
    let requests = provider.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let text = requests[0].to_string();
    assert!(aliases.iter().all(|alias| text.contains(alias)));
    assert!(!text.contains("UNTRUSTED SOURCE DESCRIPTION"));
    assert!(!text.contains("unapproved_remote_tool"));
    assert!(requests[1].to_string().contains("Public news from alpha"));
    assert!(requests[1].to_string().contains("Public news from beta"));
    drop(requests);
    // Tampering in transport on a fresh isolated task store must never
    // produce complete work or an independent certificate.
    mode.store(1, Ordering::SeqCst);
    let bad_state = root.join("tampered-state");
    let bad_provider = support::provider::start(vec![
        support::provider::tool(1, "mcp_read_plan", plan.clone()),
        support::provider::say("Unsupported success."),
    ]);
    let mut bad = args.clone();
    bad.extend([
        "--state-dir".into(),
        bad_state.display().to_string(),
        "--api-base".into(),
        bad_provider.base.clone(),
    ]);
    write_profile(&bad);
    assert_eq!(
        success(
            controller("dispatch-enqueue", &bad_state)
                .arg("job")
                .output()
                .unwrap()
        )["enqueued"],
        true
    );
    let status = success(controller("dispatch-once", &bad_state).output().unwrap());
    assert_ne!(status["status"], "completed");
    assert_ne!(status["status"], "awaiting_certification");
    assert!(!cli("certification-context", &bad)
        .output()
        .unwrap()
        .status
        .success());
    let store = jani_store::tasks::TaskStore::open(&bad_state).unwrap();
    assert_ne!(
        store.load("org", "task").unwrap().unwrap().status,
        "completed"
    );
    drop(store);
    // Credential misconfiguration must be denied at the real source, and
    // must not lead to model execution or requests to another source.
    mode.store(0, Ordering::SeqCst);
    let alpha_token = root.join("alpha-token");
    let beta_token = root.join("beta-token");
    let alpha = fs::read(&alpha_token).unwrap();
    let beta = fs::read(&beta_token).unwrap();
    private(&alpha_token, &beta);
    private(&beta_token, &alpha);
    let swapped_state = root.join("swapped-state");
    let mut swapped = args.clone();
    swapped.extend(["--state-dir".into(), swapped_state.display().to_string()]);
    write_profile(&swapped);
    let before = logs.lock().unwrap().len();
    assert_eq!(
        success(
            controller("dispatch-enqueue", &swapped_state)
                .arg("job")
                .output()
                .unwrap()
        )["enqueued"],
        true
    );
    let rejected = success(
        controller("dispatch-once", &swapped_state)
            .output()
            .unwrap(),
    );
    assert_eq!(rejected["status"], "reconciliation_required");
    assert_eq!(
        &logs.lock().unwrap()[before..],
        &[("alpha".into(), "denied".into())]
    );
    private(&alpha_token, &alpha);
    private(&beta_token, &beta);

    // Destroy the dispatcher while the second HTTPS source is still in
    // flight. An uncertain graph node may never be reissued by recovery.
    mode.store(2, Ordering::SeqCst);
    let crash_state = root.join("crash-state");
    let crash_provider =
        support::provider::start(vec![support::provider::tool(1, "mcp_read_plan", plan)]);
    let mut crash = args.clone();
    crash.extend([
        "--state-dir".into(),
        crash_state.display().to_string(),
        "--api-base".into(),
        crash_provider.base.clone(),
    ]);
    write_profile(&crash);
    assert_eq!(
        success(
            controller("dispatch-enqueue", &crash_state)
                .arg("job")
                .output()
                .unwrap()
        )["enqueued"],
        true
    );
    let baseline = logs.lock().unwrap().len();
    let mut child = controller("dispatch-once", &crash_state)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if logs.lock().unwrap()[baseline..]
            .iter()
            .any(|(source, method)| source == "beta" && method == "tools/call")
        {
            break;
        }
        if child.try_wait().unwrap().is_some() || std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("HTTPS source invocation not reached");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    let recovery = success(cli("recovery-status", &crash).output().unwrap());
    assert_eq!(recovery["recoverable"], true, "{recovery}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let resumed = loop {
        let r = success(controller("dispatch-once", &crash_state).output().unwrap());
        if r["status"] != "idle" {
            break r;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(resumed["status"], "paused", "{resumed}");
    assert_eq!(resumed["attempt"], 2);
    assert_eq!(
        logs.lock().unwrap()[baseline..]
            .iter()
            .filter(|(source, method)| source == "beta" && method == "tools/call")
            .count(),
        1
    );
    assert_eq!(crash_provider.requests.lock().unwrap().len(), 1);
    assert!(!cli("certification-context", &crash)
        .output()
        .unwrap()
        .status
        .success());
    let store = jani_store::tasks::TaskStore::open(&crash_state).unwrap();
    let cp = store.load("org", "task").unwrap().unwrap();
    assert_eq!(cp.epoch, 2);
    assert_eq!(cp.status, "paused");
    assert!(serde_json::to_string(&cp.messages)
        .unwrap()
        .contains("MCP_GRAPH_INTERRUPTED_INVOCATION_NOT_REPLAYED"));
    drop(store);
    drop(servers);
}

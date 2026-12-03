# Hosted gateway verification — 2026-11-30

**Release verdict: BLOCK.** Hosted Rust compilation and regression tests now pass; real Accounts authentication, runtime containment and independent assurance are not established.

- Tested clean Jani commit: `c4674c95562d0087aa269f1fd90799eee19f02f1`.
- SIWI revision: `996f0d74c19199c3ab5c705a7b3189c647a7f802`. A build-only subset of 26 source, manifest and embedded asset files was transferred from the authorized connector, each checked against its Git blob hash. No SIWI code is included in this evidence report.
- Runpod disposable Secure Cloud CPU, 4 vCPU, 8 GB, rust:bookworm; Rust stable 1.100.1. No application ports requested. No real account credentials, production service or public probing.
- Gateway manifest now declares Rust 1.95 minimum to align with the native toolchain; the actual verification used 1.100.1, not 1.95.
- Corrected the missing jani-store sha2 lock edge, mutable directory iterator pattern guard, unnecessary socket path allocation, approval helper argument grouping and formatting. No dependency versions changed. No lint suppressions added.

## Results

| Gate | Result |
| --- | --- |
| Locked check, default | PASS |
| Formatting | PASS |
| Strict Clippy, default | PASS |
| Default regression suite | 31 passed, 0 failed, 0 ignored |
| Locked check, all features | PASS |
| Strict Clippy, all features | PASS |
| All-features regression suite | 31 passed, 0 failed, 0 ignored (same suite; not 62 distinct cases) |

Reproduce from sibling Jani/SIWI checkouts pinned above:

```sh
cd jani/cloud
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo check --locked --all-targets --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
```

Redis compilation and feature-enabled unit tests do not prove actual Redis session-store conformance. The actual Accounts server and browser suite were not built/run. The 2,000 symbolic cases are not executed. Bubblewrap/cgroup runtime isolation and distributed recovery remain unverified. No release or deployment is authorized.

## Raw command output

The following are observed text logs, not independently signed attestations. SHA-256 values refer to exact pod log bytes; Markdown rendering may change line endings.

### cloud-verified.log

SHA-256: `e7b0dc8c737d6e2f66ec05197e5115d620f8f1c3236c8fbc82d9d5003c168f7f`

```text
rustc 1.100.1 (20ddd0171 2026-11-25)
Formatting passed
    Checking jani-cloud v0.1.0 (/tmp/jani/cloud)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.21s
    Checking jani-cloud v0.1.0 (/tmp/jani/cloud)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.57s
   Compiling jani-cloud v0.1.0 (/tmp/jani/cloud)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.15s
     Running unittests src/main.rs (target/debug/build/jani-cloud/62b265f4db05b6a3/out/jani_cloud-62b265f4db05b6a3)

running 31 tests
test approvals::tests::a_subject_entry_matches_exactly_regardless_of_email ... ok
test approvals::tests::an_unverified_email_never_grants_approval ... ok
test approvals::tests::keys_and_ids_are_validated_before_touching_the_filesystem ... ok
test approvals::tests::lists_parse_subs_and_emails_and_ignore_comments ... ok
test cgroup::tests::disk_only_limits_need_no_cgroup ... ok
test cgroup::tests::nproc_without_uid_isolation_is_called_out ... ok
test cgroup::tests::plan_refuses_unenforceable_hard_limits_only_in_require_mode ... ok
test cgroup::tests::preexec_sets_the_expected_rlimits ... ok
test egress::tests::api_base_implies_the_provider_destination ... ok
test egress::tests::authorities_split_with_defaults_and_brackets ... ok
test egress::tests::internal_addresses_are_recognised ... ok
test egress::tests::matching_is_exact_on_host_and_port ... ok
test egress::tests::rules_parse_exactly_and_refuse_wildcard_hosts ... ok
test intake::tests::receipt_owner_is_exact_authenticated_subject ... ok
test intake::tests::strict_receipt_payload_refuses_unknown_scope_fields ... ok
test organisation::tests::rejects_unknown_scope_in_task_query ... ok
test proxy::tests::only_the_page_and_the_api_are_forwarded ... ok
test secure_fs::tests::owned_read_rejects_links_fifo_and_oversized_files ... ok
test tests::legacy_intake_never_acknowledges_work ... ok
test workspace::tests::bwrap_makes_only_the_users_directory_writable_and_isolates_the_network_on_request ... ok
test workspace::tests::disk_usage_counts_blocks_and_ignores_symlinks ... ok
test workspace::tests::halted_manager_refuses_workspace_admission ... ok
test workspace::tests::isolated_network_needs_bubblewrap_and_an_allowed_destination ... ok
test workspace::tests::keys_are_stable_distinct_and_hide_the_subject ... ok
test workspace::tests::no_isolation_is_refused_unless_explicitly_allowed ... ok
test workspace::tests::production_refuses_development_isolation_plan ... ok
test workspace::tests::the_ready_line_is_parsed_strictly ... ok
test workspace::tests::uid_allocation_is_stable_per_person ... ok
test approvals::tests::the_approvers_file_is_reread_when_it_changes ... ok
test organisation::tests::bound_scope_denies_foreign_members_and_rebinding ... ok
test approvals::tests::list_pending_only_reads_redacted_approval_snapshot ... ok

test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.15s
```

### cloud-redis-check.log

SHA-256: `aca21530b84419b369c2eb7386fa36c39059e68072a72aa762238f480f280ac7`

```text
 Downloading crates ...
  Downloaded arcstr v1.2.0
  Downloaded aead v0.5.2
  Downloaded async-lock v3.5.0
  Downloaded inout v0.1.4
  Downloaded opaque-debug v0.3.1
  Downloaded sha1_smol v1.0.1
  Downloaded futures-sink v0.3.34
  Downloaded parking v2.2.1
  Downloaded ghash v0.5.1
  Downloaded openssl-probe v0.2.2
  Downloaded ctr v0.9.2
  Downloaded fastrand v2.5.0
  Downloaded polyval v0.6.2
  Downloaded rustls-native-certs v0.8.5
  Downloaded rustversion v1.0.23
  Downloaded aes-gcm v0.10.3
  Downloaded event-listener v5.4.2
  Downloaded event-listener-strategy v0.5.4
  Downloaded arc-swap v1.9.5
  Downloaded backon v1.6.0
  Downloaded cipher v0.4.4
  Downloaded combine v4.6.9
  Downloaded universal-hash v0.5.1
  Downloaded aes v0.8.4
  Downloaded tokio-util v0.7.20
  Downloaded redis v1.2.2
  Downloaded xxhash-rust v0.8.21
    Checking crypto-common v0.1.7
    Checking futures-sink v0.3.34
    Checking futures-task v0.3.34
    Checking slab v0.4.12
    Checking digest v0.10.7
    Checking inout v0.1.4
    Checking parking v2.2.1
    Checking futures-util v0.3.34
   Compiling rustversion v1.0.23
    Checking event-listener v5.4.2
    Checking sha2 v0.10.9
    Checking cipher v0.4.4
    Checking universal-hash v0.5.1
    Checking opaque-debug v0.3.1
    Checking polyval v0.6.2
    Checking event-listener-strategy v0.5.4
    Checking tokio-util v0.7.20
    Checking fastrand v2.5.0
    Checking openssl-probe v0.2.2
    Checking rustls-native-certs v0.8.5
    Checking backon v1.6.0
    Checking curve25519-dalek v4.1.3
    Checking arc-swap v1.9.5
    Checking combine v4.6.9
    Checking async-lock v3.5.0
    Checking ghash v0.5.1
    Checking ctr v0.9.2
    Checking aes v0.8.4
    Checking aead v0.5.2
    Checking xxhash-rust v0.8.21
    Checking sha1_smol v1.0.1
    Checking arcstr v1.2.0
    Checking aes-gcm v0.10.3
    Checking ed25519-dalek v2.2.0
    Checking jani-store v0.1.2 (/tmp/jani/backend/store)
    Checking hyper-util v0.1.21
    Checking tower v0.5.3
    Checking tower-http v0.6.11
    Checking jani-core v0.1.2 (/tmp/jani/backend/core)
    Checking hyper-rustls v0.27.10
    Checking axum v0.8.9
    Checking reqwest v0.12.28
    Checking siwi v0.1.0 (/tmp/siwi/crates/siwi)
    Checking redis v1.2.2
    Checking siwi-axum v0.1.0 (/tmp/siwi/crates/siwi-axum)
    Checking siwi-redis v0.1.0 (/tmp/siwi/crates/siwi-redis)
    Checking jani-cloud v0.1.0 (/tmp/jani/cloud)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 10.22s
```

### cloud-allfeatures-clippy.log

SHA-256: `4d1aec7045de1e08c8f86aa3f9308be959ce2a3d680de59f5af6705a1cad7446`

```text
    Checking jani-cloud v0.1.0 (/tmp/jani/cloud)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.48s
```

### cloud-allfeatures-tests.log

SHA-256: `1cec3a5d3be93255302a9737ef2dcd79eb44af2d60beef167f05409fdf80f681`

```text
   Compiling crypto-common v0.1.7
   Compiling futures-sink v0.3.34
   Compiling futures-task v0.3.34
   Compiling slab v0.4.12
   Compiling digest v0.10.7
   Compiling inout v0.1.4
   Compiling futures-util v0.3.34
   Compiling parking v2.2.1
   Compiling cipher v0.4.4
   Compiling sha2 v0.10.9
   Compiling event-listener v5.4.2
   Compiling universal-hash v0.5.1
   Compiling opaque-debug v0.3.1
   Compiling polyval v0.6.2
   Compiling event-listener-strategy v0.5.4
   Compiling tokio-util v0.7.20
   Compiling fastrand v2.5.0
   Compiling openssl-probe v0.2.2
   Compiling backon v1.6.0
   Compiling rustls-native-certs v0.8.5
   Compiling curve25519-dalek v4.1.3
   Compiling combine v4.6.9
   Compiling ghash v0.5.1
   Compiling arc-swap v1.9.5
   Compiling async-lock v3.5.0
   Compiling aes v0.8.4
   Compiling ctr v0.9.2
   Compiling aead v0.5.2
   Compiling hyper-util v0.1.21
   Compiling tower v0.5.3
   Compiling xxhash-rust v0.8.21
   Compiling sha1_smol v1.0.1
   Compiling tower-http v0.6.11
   Compiling arcstr v1.2.0
   Compiling aes-gcm v0.10.3
   Compiling ed25519-dalek v2.2.0
   Compiling jani-store v0.1.2 (/tmp/jani/backend/store)
   Compiling jani-core v0.1.2 (/tmp/jani/backend/core)
   Compiling hyper-rustls v0.27.10
   Compiling reqwest v0.12.28
   Compiling redis v1.2.2
   Compiling axum v0.8.9
   Compiling siwi v0.1.0 (/tmp/siwi/crates/siwi)
   Compiling siwi-axum v0.1.0 (/tmp/siwi/crates/siwi-axum)
   Compiling siwi-redis v0.1.0 (/tmp/siwi/crates/siwi-redis)
   Compiling jani-cloud v0.1.0 (/tmp/jani/cloud)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 16.58s
     Running unittests src/main.rs (target/debug/build/jani-cloud/f4aca91bbab6d4ff/out/jani_cloud-f4aca91bbab6d4ff)

running 31 tests
test approvals::tests::a_subject_entry_matches_exactly_regardless_of_email ... ok
test approvals::tests::an_unverified_email_never_grants_approval ... ok
test approvals::tests::keys_and_ids_are_validated_before_touching_the_filesystem ... ok
test approvals::tests::lists_parse_subs_and_emails_and_ignore_comments ... ok
test cgroup::tests::disk_only_limits_need_no_cgroup ... ok
test cgroup::tests::nproc_without_uid_isolation_is_called_out ... ok
test cgroup::tests::plan_refuses_unenforceable_hard_limits_only_in_require_mode ... ok
test cgroup::tests::preexec_sets_the_expected_rlimits ... ok
test egress::tests::api_base_implies_the_provider_destination ... ok
test egress::tests::authorities_split_with_defaults_and_brackets ... ok
test egress::tests::internal_addresses_are_recognised ... ok
test egress::tests::matching_is_exact_on_host_and_port ... ok
test egress::tests::rules_parse_exactly_and_refuse_wildcard_hosts ... ok
test intake::tests::receipt_owner_is_exact_authenticated_subject ... ok
test intake::tests::strict_receipt_payload_refuses_unknown_scope_fields ... ok
test organisation::tests::rejects_unknown_scope_in_task_query ... ok
test proxy::tests::only_the_page_and_the_api_are_forwarded ... ok
test secure_fs::tests::owned_read_rejects_links_fifo_and_oversized_files ... ok
test tests::legacy_intake_never_acknowledges_work ... ok
test workspace::tests::bwrap_makes_only_the_users_directory_writable_and_isolates_the_network_on_request ... ok
test workspace::tests::disk_usage_counts_blocks_and_ignores_symlinks ... ok
test workspace::tests::halted_manager_refuses_workspace_admission ... ok
test workspace::tests::isolated_network_needs_bubblewrap_and_an_allowed_destination ... ok
test workspace::tests::keys_are_stable_distinct_and_hide_the_subject ... ok
test workspace::tests::no_isolation_is_refused_unless_explicitly_allowed ... ok
test workspace::tests::production_refuses_development_isolation_plan ... ok
test workspace::tests::the_ready_line_is_parsed_strictly ... ok
test workspace::tests::uid_allocation_is_stable_per_person ... ok
test organisation::tests::bound_scope_denies_foreign_members_and_rebinding ... ok
test approvals::tests::the_approvers_file_is_reread_when_it_changes ... ok
test approvals::tests::list_pending_only_reads_redacted_approval_snapshot ... ok

test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.14s
```

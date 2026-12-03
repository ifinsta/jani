//! What a confined command can and cannot reach, shown on the host that runs the
//! test with its real sandbox backend. A host with no backend skips, unless
//! `JANI_REQUIRE_SANDBOX=1` says that it must have one.

use serde_json::Value;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

mod support;

const BACKEND: &str = if cfg!(target_os = "macos") {
    "seatbelt"
} else if cfg!(windows) {
    "appcontainer"
} else {
    "bwrap"
};

const SECRET: &str = "sandbox-test-secret-value";

struct Host {
    repo: PathBuf,
    outside: PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.repo);
        let _ = std::fs::remove_dir_all(&self.outside);
    }
}

fn host() -> Host {
    let repo = support::unique_temp_dir("jani-confine");
    let outside = support::unique_temp_dir("jani-outside");
    std::fs::write(repo.join("readme.txt"), "inside the worktree\n").unwrap();
    std::fs::write(repo.join(".env"), format!("TOKEN={SECRET}\n")).unwrap();
    std::fs::create_dir_all(repo.join("out")).unwrap();
    std::fs::create_dir_all(repo.join(".jani")).unwrap();
    std::fs::write(repo.join(".jani/private"), SECRET).unwrap();
    std::fs::write(outside.join("private.txt"), SECRET).unwrap();
    Host { repo, outside }
}

/// Run `argv` through `jani sandbox run`.
fn confined(host: &Host, argv: &[&str]) -> Result<Value, String> {
    let out = support::jani()
        .args(["sandbox", "run", "--sandbox", BACKEND, "--repo"])
        .arg(&host.repo)
        .arg("--state-dir")
        .arg(host.repo.join(".jani"))
        .args(["--allow-write", "--write-path", "out", "--"])
        .args(argv)
        .env_remove("JANI_POLICY")
        .env_remove("JANI_IDENTITY")
        .env_remove("JANI_SANDBOX")
        .env_remove("JANI_SANDBOX_NET")
        .output()
        .unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())
}

#[cfg(unix)]
fn read(path: &str) -> Vec<String> {
    vec!["cat".into(), path.into()]
}

#[cfg(windows)]
fn read(path: &str) -> Vec<String> {
    ["cmd", "/d", "/c", "type", path].map(String::from).to_vec()
}

#[cfg(unix)]
fn create(path: &str) -> Vec<String> {
    ["sh", "-c", "echo made > \"$1\"", "sh", path]
        .map(String::from)
        .to_vec()
}

#[cfg(windows)]
fn create(path: &str) -> Vec<String> {
    ["cmd", "/d", "/c", "echo", "made", ">", path]
        .map(String::from)
        .to_vec()
}

#[cfg(unix)]
fn connect(port: u16) -> Vec<String> {
    vec![
        "bash".into(),
        "-c".into(),
        format!("exec 3<>/dev/tcp/127.0.0.1/{port}"),
    ]
}

#[cfg(windows)]
fn connect(port: u16) -> Vec<String> {
    // Nothing answers, so curl gives up; only whether it connected matters.
    vec![
        "curl".into(),
        "--silent".into(),
        "--max-time".into(),
        "5".into(),
        format!("http://127.0.0.1:{port}/"),
    ]
}

fn run(host: &Host, argv: Vec<String>) -> Value {
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    confined(host, &argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"))
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn a_confined_command_reaches_only_what_it_was_given() {
    let host = host();
    let first = read("readme.txt");
    let first: Vec<&str> = first.iter().map(String::as_str).collect();
    let allowed = match confined(&host, &first) {
        Ok(value) => value,
        Err(error) => {
            assert!(
                std::env::var("JANI_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "this host must have the {BACKEND} backend: {error}"
            );
            eprintln!("skipped: no {BACKEND} backend on this host: {error}");
            return;
        }
    };
    assert_eq!(allowed["filesystemConfined"], true);
    assert_eq!(allowed["exitCode"], 0, "{allowed}");
    assert!(allowed["stdout"]
        .as_str()
        .unwrap()
        .contains("inside the worktree"));

    // Writing inside the approved scope works; writing beside it does not.
    let inside = Path::new("out").join("new.txt");
    let wrote = run(&host, create(text(&inside)));
    assert_eq!(wrote["exitCode"], 0, "{wrote}");
    assert!(host.repo.join(&inside).is_file());
    run(&host, create("beside.txt"));
    assert!(!host.repo.join("beside.txt").exists());
    let beyond = host.outside.join("made.txt");
    run(&host, create(text(&beyond)));
    assert!(!beyond.exists());

    // Nothing outside the worktree, no credential file, and none of Jani's state.
    let private = host.outside.join("private.txt");
    for path in [
        text(&private).to_string(),
        ".env".to_string(),
        text(&Path::new(".jani").join("private")).to_string(),
    ] {
        let seen = run(&host, read(&path));
        assert!(!seen.to_string().contains(SECRET), "{path}: {seen}");
    }
    // The grants end with the command: the files are still the operator's.
    assert!(std::fs::read_to_string(host.repo.join(".env"))
        .unwrap()
        .contains(SECRET));

    // No network, not even to this machine. The same command connects when it
    // is not confined, so a refusal here is the sandbox's doing.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let dial = connect(listener.local_addr().unwrap().port());
    std::process::Command::new(&dial[0])
        .args(&dial[1..])
        .status()
        .unwrap();
    assert!(
        listener.accept().is_ok(),
        "the unconfined control did not connect"
    );
    let reached = run(&host, dial);
    assert_eq!(reached["networkConfined"], true);
    assert!(
        listener.accept().is_err(),
        "the command connected: {reached}"
    );
}

#[test]
fn sandbox_run_never_runs_a_command_unconfined() {
    let host = host();
    for mode in ["off", "windows-job"] {
        let out = support::jani()
            .args(["sandbox", "run", "--sandbox", mode, "--repo"])
            .arg(&host.repo)
            .args(["--", "git", "--version"])
            .env_remove("JANI_SANDBOX")
            .output()
            .unwrap();
        assert!(!out.status.success(), "{mode}");
    }
    let out = support::jani()
        .args(["sandbox", "run", "--repo"])
        .arg(&host.repo)
        .args(["--", "git", "--version"])
        .env_remove("JANI_SANDBOX")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("explicit --sandbox"));
}

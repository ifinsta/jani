//! macOS confinement through `sandbox-exec` (Seatbelt).
//!
//! The profile denies everything and then allows what a build needs: running
//! programs, reading the system and toolchains, reading the worktree, and
//! writing the approved scopes and a scratch directory. Credential files in the
//! worktree and Jani's state are denied again afterwards, and the network is
//! off unless the policy opens it. Apple documents the profile language only
//! partly, so a backend is used only after a probe shows that it refuses a read
//! it should refuse on this host.

use crate::config::JResult;
use crate::types::NetworkPolicy;
use std::path::{Path, PathBuf};

pub const PROGRAM: &str = "/usr/bin/sandbox-exec";

/// Read-only system locations a toolchain needs. Home directories are not among
/// them.
const SYSTEM: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
    "/opt",
    "/dev",
    "/private/etc",
    "/private/var/db",
    "/private/var/select",
    "/Applications/Xcode.app",
];

/// What one command may touch. Every path must already be canonical: Seatbelt
/// matches the real path, not the one that was typed.
pub struct Access<'a> {
    pub root: &'a Path,
    pub scratch: &'a Path,
    pub writable: &'a [PathBuf],
    pub readable: &'a [PathBuf],
    pub hidden: &'a [PathBuf],
    pub network: NetworkPolicy,
}

/// A profile and the `-D` parameters it refers to. Paths travel as parameters,
/// so no path can change what the profile says.
pub fn profile(access: &Access<'_>) -> JResult<(String, Vec<(String, String)>)> {
    let mut params = Vec::new();
    let mut param = |name: String, path: &Path| -> JResult<String> {
        let value = path
            .to_str()
            .ok_or("sandbox path is not valid UTF-8")?
            .to_string();
        params.push((name.clone(), value));
        Ok(format!("(param \"{name}\")"))
    };
    let mut text = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow signal (target same-sandbox))\n\
         (allow process-info* (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow ipc-posix-sem)\n\
         (allow ipc-posix-shm)\n\
         (allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\") (global-name \"com.apple.system.logger\") (global-name \"com.apple.system.notification_center\"))\n\
         (allow file-read-metadata)\n\
         (allow file-read* (literal \"/\"))\n\
         (allow file-write-data (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))\n",
    );
    for dir in SYSTEM {
        text.push_str(&format!("(allow file-read* (subpath \"{dir}\"))\n"));
    }
    let root = param("ROOT".into(), access.root)?;
    text.push_str(&format!("(allow file-read* (subpath {root}))\n"));
    for (i, path) in access.readable.iter().enumerate() {
        let name = param(format!("R{i}"), path)?;
        text.push_str(&format!("(allow file-read* (subpath {name}))\n"));
    }
    let scratch = param("SCRATCH".into(), access.scratch)?;
    text.push_str(&format!(
        "(allow file-read* file-write* (subpath {scratch}))\n"
    ));
    for (i, path) in access.writable.iter().enumerate() {
        let name = param(format!("W{i}"), path)?;
        text.push_str(&format!("(allow file-write* (subpath {name}))\n"));
    }
    text.push_str(&format!(
        "(deny file-read* file-write* (regex #\"^{}/(.*/)?(\\.env(\\.[^/]*)?|\\.netrc|\\.npmrc|\\.git-credentials|credentials(\\.toml|\\.txt)?|id_(rsa|dsa|ecdsa|ed25519)|[^/]*\\.(pem|key|p12|pfx))$\"))\n",
        regex_literal(access.root)?
    ));
    for (i, path) in access.hidden.iter().enumerate() {
        let name = param(format!("H{i}"), path)?;
        text.push_str(&format!("(deny file-read* file-write* (subpath {name}))\n"));
    }
    match access.network {
        NetworkPolicy::Deny => text.push_str("(deny network*)\n"),
        NetworkPolicy::Loopback => text.push_str(
            "(allow network-outbound (remote ip \"localhost:*\"))\n\
             (allow network-bind (local ip \"localhost:*\"))\n\
             (allow network-inbound (local ip \"localhost:*\"))\n",
        ),
        NetworkPolicy::Host => text.push_str(
            "(allow network*)\n\
             (allow system-socket)\n\
             (allow mach-lookup (global-name \"com.apple.dnssd.service\"))\n",
        ),
    }
    Ok((text, params))
}

/// `path` as it can appear inside a `#"..."` regular expression.
fn regex_literal(path: &Path) -> JResult<String> {
    let text = path.to_str().ok_or("sandbox path is not valid UTF-8")?;
    if text.contains(['"', '\n', '\r']) {
        return Err("sandbox worktree path contains a quote or newline".into());
    }
    let mut out = String::new();
    for c in text.chars() {
        if "\\.^$|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    Ok(out)
}

/// The argument vector for `sandbox-exec`, ending where the command begins.
pub fn arguments(access: &Access<'_>) -> JResult<Vec<String>> {
    let (text, params) = profile(access)?;
    let mut args = Vec::new();
    for (name, value) in params {
        args.push("-D".to_string());
        args.push(format!("{name}={value}"));
    }
    args.push("-p".into());
    args.push(text);
    Ok(args)
}

/// Show on this host that the profile loads and refuses a read outside it.
#[cfg(target_os = "macos")]
pub fn probe() -> JResult<()> {
    use std::process::Command;
    use std::sync::OnceLock;
    static RESULT: OnceLock<JResult<()>> = OnceLock::new();
    RESULT
        .get_or_init(|| {
            let base = std::env::temp_dir().join(format!(
                "jani-seatbelt-probe-{}",
                crate::process::unique_id()
            ));
            let outcome = (|| -> JResult<()> {
                let inside = base.join("inside");
                let scratch = base.join("scratch");
                for dir in [&inside, &scratch] {
                    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                }
                std::fs::write(inside.join("seen"), "seen").map_err(|e| e.to_string())?;
                std::fs::write(base.join("unseen"), "unseen").map_err(|e| e.to_string())?;
                let base = base.canonicalize().map_err(|e| e.to_string())?;
                let (inside, scratch) = (base.join("inside"), base.join("scratch"));
                let args = arguments(&Access {
                    root: &inside,
                    scratch: &scratch,
                    writable: &[],
                    readable: &[],
                    hidden: &[],
                    network: NetworkPolicy::Deny,
                })?;
                let cat = |file: &Path| -> JResult<bool> {
                    let mut command = Command::new(PROGRAM);
                    command.env_clear().args(&args).arg("/bin/cat").arg(file);
                    let out = crate::process::execute(&mut command, &inside, 10)?;
                    Ok(!out.timed_out && out.code == Some(0))
                };
                if !cat(&inside.join("seen"))? {
                    return Err("a permitted read failed".into());
                }
                if cat(&base.join("unseen"))? {
                    return Err("a read outside the profile succeeded".into());
                }
                Ok(())
            })();
            let _ = std::fs::remove_dir_all(&base);
            outcome.map_err(|why| {
                format!("sandbox-exec readiness probe failed ({why}); refusing confinement claim. --sandbox off runs commands unconfined")
            })
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access<'a>(root: &'a Path, writable: &'a [PathBuf], network: NetworkPolicy) -> Access<'a> {
        Access {
            root,
            scratch: Path::new("/private/tmp/s"),
            writable,
            readable: &[],
            hidden: &[],
            network,
        }
    }

    #[test]
    fn paths_are_parameters_and_the_default_is_deny() {
        let root = Path::new("/Users/a/proj\") (allow default) (\"");
        let writable = [PathBuf::from("/Users/a/proj/src")];
        assert!(profile(&access(root, &writable, NetworkPolicy::Deny)).is_err());
        let root = Path::new("/Users/a/pro(j)");
        let (text, params) = profile(&access(root, &writable, NetworkPolicy::Deny)).unwrap();
        assert!(text.starts_with("(version 1)\n(deny default)"));
        assert!(text.contains("(deny network*)"));
        assert!(!text.contains("allow network"));
        assert!(!text.contains("/Users/a/proj/src"));
        assert!(text.contains("^/Users/a/pro\\(j\\)/"));
        assert!(params.contains(&("W0".into(), "/Users/a/proj/src".into())));
        assert!(!text.contains("(subpath \"/Users"));
    }

    #[test]
    fn loopback_opens_only_localhost() {
        let (text, _) = profile(&access(Path::new("/r"), &[], NetworkPolicy::Loopback)).unwrap();
        assert!(text.contains("localhost:*") && !text.contains("(allow network*)"));
    }

    #[test]
    fn credential_rules_come_after_the_allowances() {
        let (text, _) = profile(&access(Path::new("/r"), &[], NetworkPolicy::Deny)).unwrap();
        let allow = text
            .find("(allow file-read* (subpath (param \"ROOT\")))")
            .unwrap();
        let deny = text.find("(deny file-read* file-write* (regex").unwrap();
        assert!(allow < deny);
    }
}

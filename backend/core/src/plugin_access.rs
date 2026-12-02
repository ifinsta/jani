//! Who may use an installed plugin.
//!
//! A plugin the administrator put on the server is on for everyone until someone
//! says otherwise, so existing deployments behave as before. A rule can only
//! narrow that: switch a plugin off, block a person or team, or limit it to named
//! people and teams. Nothing here can make a plugin more capable; the signed
//! manifest, policy and broker still decide what each call may do.
//!
//! The rules live in `<state-dir>/plugin-access.json` and are read on every
//! check, so a change made from the web page, the terminal or another process
//! takes effect on the next call without a restart. An unreadable file turns every
//! plugin off rather than on.

use crate::types::now_unix;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const VERSION: u32 = 1;
const MAX_NAMES: usize = 256;
const MAX_NAME_BYTES: usize = 128;
const MAX_PLUGINS: usize = 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Audience {
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

impl Audience {
    pub fn is_empty(&self) -> bool {
        self.principals.is_empty() && self.groups.is_empty()
    }

    fn matches(&self, principal: &str, groups: &[String]) -> Option<String> {
        if self.principals.iter().any(|p| p == principal) {
            return Some(principal.to_string());
        }
        groups
            .iter()
            .find(|g| self.groups.contains(g))
            .map(|g| format!("team {g}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// When not empty, only these people and teams may use the plugin.
    #[serde(default)]
    pub only: Audience,
    /// These people and teams may not, whatever else is set.
    #[serde(default)]
    pub blocked: Audience,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub updated_by: String,
}

fn yes() -> bool {
    true
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            enabled: true,
            only: Audience::default(),
            blocked: Audience::default(),
            updated_at: 0,
            updated_by: String::new(),
        }
    }
}

impl Rule {
    /// `Ok` when this person may use the plugin, otherwise why not, in words a
    /// person can act on.
    pub fn check(&self, principal: &str, groups: &[String]) -> Result<(), String> {
        if !self.enabled {
            return Err("it is turned off".into());
        }
        if let Some(who) = self.blocked.matches(principal, groups) {
            return Err(format!("it is turned off for {who}"));
        }
        if !self.only.is_empty() && self.only.matches(principal, groups).is_none() {
            return Err("it is limited to specific people and teams".into());
        }
        Ok(())
    }

    /// One line for a list: "On for everyone", "Off", "On for 2 people and teams".
    pub fn summary(&self) -> String {
        if !self.enabled {
            return "Off".into();
        }
        let limited = self.only.principals.len() + self.only.groups.len();
        let blocked = self.blocked.principals.len() + self.blocked.groups.len();
        match (limited, blocked) {
            (0, 0) => "On for everyone".into(),
            (n, 0) => format!("On for {n} {}", noun(n)),
            (0, b) => format!("On, except {b} {}", noun(b)),
            (n, b) => format!("On for {n} {}, except {b}", noun(n)),
        }
    }
}

fn noun(count: usize) -> &'static str {
    if count == 1 {
        "person or team"
    } else {
        "people and teams"
    }
}

/// A person or a team, as typed: `person:alice`, `team:ops`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    Person(String),
    Team(String),
}

impl Who {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (kind, name) = text
            .split_once(':')
            .ok_or("name a person or a team as person:NAME or team:NAME")?;
        let name = valid_name(name)?;
        match kind {
            "person" | "user" => Ok(Self::Person(name)),
            "team" | "group" => Ok(Self::Team(name)),
            _ => Err("name a person or a team as person:NAME or team:NAME".into()),
        }
    }

    pub fn from_parts(kind: &str, name: &str) -> Result<Self, String> {
        Self::parse(&format!("{kind}:{name}"))
    }

    pub fn label(&self) -> String {
        match self {
            Self::Person(name) => format!("person {name}"),
            Self::Team(name) => format!("team {name}"),
        }
    }
}

fn valid_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(format!("a name must be 1 to {MAX_NAME_BYTES} bytes"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("a name must not contain control characters".into());
    }
    Ok(name.to_string())
}

/// One change to one plugin's rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Enable,
    Disable,
    Block(Who),
    Unblock(Who),
    /// Add to the list of people and teams the plugin is limited to.
    Allow(Who),
    /// Remove from that list.
    Disallow(Who),
    /// Clear the list: everyone not blocked may use it.
    Everyone,
}

impl Change {
    /// Stable name for the audit record.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Block(_) => "block",
            Self::Unblock(_) => "unblock",
            Self::Allow(_) => "allow",
            Self::Disallow(_) => "disallow",
            Self::Everyone => "everyone",
        }
    }

    /// Parse the words used by the terminal and the web page.
    pub fn parse(action: &str, who: Option<Who>) -> Result<Self, String> {
        let need = |who: Option<Who>| who.ok_or_else(|| format!("{action} needs a person or team"));
        match action {
            "enable" => Ok(Self::Enable),
            "disable" => Ok(Self::Disable),
            "everyone" => Ok(Self::Everyone),
            "block" => Ok(Self::Block(need(who)?)),
            "unblock" => Ok(Self::Unblock(need(who)?)),
            "allow" => Ok(Self::Allow(need(who)?)),
            "disallow" => Ok(Self::Disallow(need(who)?)),
            other => Err(format!(
                "unknown action '{other}'; use enable, disable, block, unblock, allow, disallow or everyone"
            )),
        }
    }

    pub fn subject(&self) -> Option<&Who> {
        match self {
            Self::Block(who) | Self::Unblock(who) | Self::Allow(who) | Self::Disallow(who) => {
                Some(who)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessFile {
    pub version: u32,
    #[serde(default)]
    pub plugins: BTreeMap<String, Rule>,
}

impl Default for AccessFile {
    fn default() -> Self {
        Self {
            version: VERSION,
            plugins: BTreeMap::new(),
        }
    }
}

impl AccessFile {
    /// The rule for a plugin; a plugin nobody has touched is on for everyone.
    pub fn rule(&self, plugin_id: &str) -> Rule {
        self.plugins.get(plugin_id).cloned().unwrap_or_default()
    }

    pub fn check(&self, plugin_id: &str, principal: &str, groups: &[String]) -> Result<(), String> {
        self.rule(plugin_id).check(principal, groups)
    }
}

pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join("plugin-access.json")
}

/// Read the rules. No file means no rules; a file that cannot be trusted is an
/// error, and callers treat that as "off".
pub fn load(state_dir: &Path) -> Result<AccessFile, String> {
    let file = path(state_dir);
    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AccessFile::default())
        }
        Err(error) => return Err(format!("cannot read {}: {error}", file.display())),
    };
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(format!("{} is too large", file.display()));
    }
    let parsed: AccessFile = serde_json::from_slice(&bytes)
        .map_err(|error| format!("{} is not valid: {error}", file.display()))?;
    if parsed.version != VERSION {
        return Err(format!(
            "{} has unsupported version {}",
            file.display(),
            parsed.version
        ));
    }
    Ok(parsed)
}

fn with_lock<T>(state_dir: &Path, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(state_dir.join("plugin-access.lock"))
        .map_err(|e| e.to_string())?;
    lock.lock()
        .map_err(|e| format!("plugin access lock: {e}"))?;
    let out = f();
    let _ = lock.unlock();
    out
}

fn save(state_dir: &Path, file: &AccessFile) -> Result<(), String> {
    let target = path(state_dir);
    let temp = state_dir.join(format!(
        ".plugin-access.{}.tmp",
        crate::process::unique_id()
    ));
    let bytes = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
    std::fs::write(&temp, &bytes).map_err(|e| format!("cannot write plugin access: {e}"))?;
    std::fs::rename(&temp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        format!("cannot save plugin access: {e}")
    })
}

fn push_unique(list: &mut Vec<String>, name: &str) -> Result<(), String> {
    if list.iter().any(|existing| existing == name) {
        return Ok(());
    }
    if list.len() >= MAX_NAMES {
        return Err(format!("at most {MAX_NAMES} names per list"));
    }
    list.push(name.to_string());
    Ok(())
}

fn apply(rule: &mut Rule, change: &Change) -> Result<(), String> {
    match change {
        Change::Enable => rule.enabled = true,
        Change::Disable => rule.enabled = false,
        Change::Everyone => rule.only = Audience::default(),
        Change::Block(who) => match who {
            Who::Person(name) => push_unique(&mut rule.blocked.principals, name)?,
            Who::Team(name) => push_unique(&mut rule.blocked.groups, name)?,
        },
        Change::Unblock(who) => match who {
            Who::Person(name) => rule.blocked.principals.retain(|n| n != name),
            Who::Team(name) => rule.blocked.groups.retain(|n| n != name),
        },
        Change::Allow(who) => match who {
            Who::Person(name) => push_unique(&mut rule.only.principals, name)?,
            Who::Team(name) => push_unique(&mut rule.only.groups, name)?,
        },
        Change::Disallow(who) => match who {
            Who::Person(name) => rule.only.principals.retain(|n| n != name),
            Who::Team(name) => rule.only.groups.retain(|n| n != name),
        },
    }
    Ok(())
}

/// Apply one change under a lock and return the rule as saved. A rule that ends
/// up identical to the default is dropped, so the file only holds exceptions.
pub fn update(
    state_dir: &Path,
    plugin_id: &str,
    change: &Change,
    by: &str,
) -> Result<Rule, String> {
    with_lock(state_dir, || {
        let mut file = load(state_dir)?;
        if !file.plugins.contains_key(plugin_id) && file.plugins.len() >= MAX_PLUGINS {
            return Err("too many plugins have access rules".into());
        }
        let mut rule = file.rule(plugin_id);
        apply(&mut rule, change)?;
        rule.updated_at = now_unix();
        rule.updated_by = by.to_string();
        let neutral = rule.enabled && rule.only.is_empty() && rule.blocked.is_empty();
        if neutral {
            file.plugins.remove(plugin_id);
        } else {
            file.plugins.insert(plugin_id.to_string(), rule.clone());
        }
        save(state_dir, &file)?;
        Ok(rule)
    })
}

/// Forget a plugin's rule (it was uninstalled), so a later plugin with the same
/// id does not inherit it.
pub fn forget(state_dir: &Path, plugin_id: &str) -> Result<(), String> {
    with_lock(state_dir, || {
        let mut file = load(state_dir)?;
        if file.plugins.remove(plugin_id).is_some() {
            save(state_dir, &file)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "jani-plugin-access-{name}-{}",
            crate::process::unique_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn team(name: &str) -> Who {
        Who::Team(name.into())
    }

    fn person(name: &str) -> Who {
        Who::Person(name.into())
    }

    #[test]
    fn an_untouched_plugin_is_on_for_everyone() {
        let dir = temp("default");
        let file = load(&dir).unwrap();
        assert!(file.check("p", "alice", &[]).is_ok());
        assert_eq!(file.rule("p").summary(), "On for everyone");
    }

    #[test]
    fn switching_off_stops_everyone_and_switching_on_restores_it() {
        let dir = temp("off");
        update(&dir, "p", &Change::Disable, "op").unwrap();
        let error = load(&dir)
            .unwrap()
            .check("p", "alice", &["ops".into()])
            .unwrap_err();
        assert!(error.contains("turned off"), "{error}");
        update(&dir, "p", &Change::Enable, "op").unwrap();
        assert!(load(&dir).unwrap().check("p", "alice", &[]).is_ok());
        assert!(
            !path(&dir).exists() || load(&dir).unwrap().plugins.is_empty(),
            "a rule equal to the default is not kept"
        );
    }

    #[test]
    fn a_person_or_a_team_can_be_blocked() {
        let dir = temp("block");
        update(&dir, "p", &Change::Block(person("mallory")), "op").unwrap();
        update(&dir, "p", &Change::Block(team("contractors")), "op").unwrap();
        let file = load(&dir).unwrap();
        assert!(file.check("p", "alice", &["ops".into()]).is_ok());
        assert!(file.check("p", "mallory", &[]).is_err());
        let error = file.check("p", "bob", &["contractors".into()]).unwrap_err();
        assert!(error.contains("team contractors"), "{error}");
        assert_eq!(file.rule("p").summary(), "On, except 2 people and teams");
        update(&dir, "p", &Change::Unblock(team("contractors")), "op").unwrap();
        assert!(load(&dir)
            .unwrap()
            .check("p", "bob", &["contractors".into()])
            .is_ok());
    }

    #[test]
    fn limiting_to_named_people_and_teams_excludes_everyone_else() {
        let dir = temp("only");
        update(&dir, "p", &Change::Allow(team("support")), "op").unwrap();
        update(&dir, "p", &Change::Allow(person("alice")), "op").unwrap();
        let file = load(&dir).unwrap();
        assert!(file.check("p", "alice", &[]).is_ok());
        assert!(file.check("p", "bob", &["support".into()]).is_ok());
        let error = file.check("p", "carol", &["sales".into()]).unwrap_err();
        assert!(error.contains("limited"), "{error}");
        // Blocking beats allowing.
        update(&dir, "p", &Change::Block(person("alice")), "op").unwrap();
        assert!(load(&dir).unwrap().check("p", "alice", &[]).is_err());
        update(&dir, "p", &Change::Everyone, "op").unwrap();
        assert!(load(&dir).unwrap().check("p", "carol", &[]).is_ok());
    }

    #[test]
    fn rules_are_per_plugin() {
        let dir = temp("per-plugin");
        update(&dir, "a", &Change::Disable, "op").unwrap();
        let file = load(&dir).unwrap();
        assert!(file.check("a", "x", &[]).is_err());
        assert!(file.check("b", "x", &[]).is_ok());
    }

    #[test]
    fn a_corrupt_file_is_an_error_not_an_open_door() {
        let dir = temp("corrupt");
        std::fs::write(path(&dir), b"{not json").unwrap();
        assert!(load(&dir).is_err());
        std::fs::write(path(&dir), br#"{"version":1,"plugins":{},"extra":1}"#).unwrap();
        assert!(load(&dir).is_err(), "unknown fields are refused");
        std::fs::write(path(&dir), br#"{"version":2,"plugins":{}}"#).unwrap();
        assert!(load(&dir).unwrap_err().contains("version"));
        // A change cannot paper over a damaged file either.
        assert!(update(&dir, "p", &Change::Enable, "op").is_err());
    }

    #[test]
    fn names_are_checked_and_parsed() {
        assert_eq!(Who::parse("person:alice").unwrap(), person("alice"));
        assert_eq!(Who::parse("team:ops").unwrap(), team("ops"));
        assert_eq!(Who::parse("group:ops").unwrap(), team("ops"));
        assert!(Who::parse("alice").is_err());
        assert!(Who::parse("robot:r2").is_err());
        assert!(Who::parse("person:").is_err());
        assert!(Who::parse("person:a\nb").is_err());
        assert!(Who::parse(&format!("team:{}", "x".repeat(200))).is_err());
        assert!(Change::parse("block", None).is_err());
        assert!(Change::parse("allow", Some(team("t"))).is_ok());
        assert!(Change::parse("destroy", None).is_err());
    }

    #[test]
    fn forgetting_drops_the_rule() {
        let dir = temp("forget");
        update(&dir, "p", &Change::Disable, "op").unwrap();
        forget(&dir, "p").unwrap();
        assert!(load(&dir).unwrap().check("p", "x", &[]).is_ok());
    }

    #[test]
    fn who_changed_it_is_recorded() {
        let dir = temp("by");
        let rule = update(&dir, "p", &Change::Disable, "alice").unwrap();
        assert_eq!(rule.updated_by, "alice");
        assert!(rule.updated_at > 0);
    }

    #[test]
    fn concurrent_changes_are_not_lost() {
        let dir = temp("race");
        let handles: Vec<_> = (0..8)
            .map(|n| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    update(
                        &dir,
                        "p",
                        &Change::Block(Who::Person(format!("user-{n}"))),
                        "op",
                    )
                    .unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(load(&dir).unwrap().rule("p").blocked.principals.len(), 8);
    }
}

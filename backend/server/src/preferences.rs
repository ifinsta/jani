//! Editable operator guidance. Learned project memory and authority have their own paths.
use crate::config::{Config, JResult};
use crate::identity::VerifiedIdentity;
use jani_store::preferences::PreferenceStore;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const MAX_NOTE_CHARS: usize = 1_200;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Planning {
    ReversibleAssumptions,
    DiscussTradeoffs,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Verification {
    Focused,
    Broader,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Reporting {
    SummaryFirst,
    Detailed,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Preferences {
    planning: Option<Planning>,
    verification: Option<Verification>,
    reporting: Option<Reporting>,
    notes: String,
}

impl Preferences {
    fn validate(&mut self) -> JResult<()> {
        self.notes = self.notes.trim().replace("\r\n", "\n");
        if self.notes.chars().count() > MAX_NOTE_CHARS
            || self
                .notes
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(format!("Notes can contain up to {MAX_NOTE_CHARS} characters, with ordinary line breaks and tabs."));
        }
        if crate::data::redact_text(&self.notes).1 != 0 {
            return Err("Remove the detected secret from your notes before saving.".into());
        }
        Ok(())
    }
}

#[derive(Default, Serialize)]
pub struct Document {
    revision: i64,
    preferences: Preferences,
}

#[derive(Default, Serialize)]
pub struct Profile {
    personal: Document,
    project: Document,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Scope {
    Personal,
    Project,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    scope: Scope,
    revision: i64,
    preferences: Preferences,
}

pub fn enabled(cfg: &Config) -> bool {
    !cfg.governed() && std::env::var("JANI_UI_PROXIED").as_deref() != Ok("1")
}

fn home() -> JResult<PathBuf> {
    crate::config::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            "An absolute home directory is required for operator preferences.".to_string()
        })?
        .canonicalize()
        .map_err(|_| "The home directory is unavailable.".into())
}

pub fn load(cfg: &Config, id: &VerifiedIdentity) -> JResult<Profile> {
    let mut profile = Profile::default();
    if let Some(store) = PreferenceStore::open(&home()?, false)? {
        for (scope, revision, body) in
            store.read(&id.tenant, &id.principal, &cfg.root.to_string_lossy())?
        {
            let mut preferences: Preferences =
                serde_json::from_str(&body).map_err(|e| e.to_string())?;
            preferences.validate()?;
            let slot = if scope.is_empty() {
                &mut profile.personal
            } else {
                &mut profile.project
            };
            *slot = Document {
                revision,
                preferences,
            };
        }
    }
    Ok(profile)
}

pub fn save(
    cfg: &Config,
    id: &VerifiedIdentity,
    mut edit: Edit,
) -> Result<Document, (u16, String)> {
    if !(0..i64::MAX).contains(&edit.revision) {
        return Err((400, "The preference revision is invalid.".into()));
    }
    edit.preferences.validate().map_err(|error| (400, error))?;
    let workspace = cfg.root.to_string_lossy();
    let key = match edit.scope {
        Scope::Personal => "",
        Scope::Project => &workspace,
    };
    let unavailable = || (500, "Unable to save operator preferences.".to_string());
    let store = PreferenceStore::open(&home().map_err(|_| unavailable())?, true)
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    let body = serde_json::to_string(&edit.preferences).map_err(|_| unavailable())?;
    if !store
        .save(&id.tenant, &id.principal, key, edit.revision, &body)
        .map_err(|_| unavailable())?
    {
        return Err((
            409,
            "Preferences changed in another tab. Reopen this panel to load the latest version."
                .into(),
        ));
    }
    Ok(Document {
        revision: edit.revision + 1,
        preferences: edit.preferences,
    })
}

pub fn prompt(cfg: &Config, id: &VerifiedIdentity) -> JResult<String> {
    if !enabled(cfg) {
        return Ok(String::new());
    }
    let profile = load(cfg, id)?;
    let personal = profile.personal.preferences;
    let project = profile.project.preferences;
    let mut lines = Vec::new();
    if let Some(planning) = project.planning.or(personal.planning) {
        lines.push(match planning {
            Planning::ReversibleAssumptions => "Proceed on routine, reversible decisions and report material assumptions. Ask when the choice materially affects scope, risk or outcomes.",
            Planning::DiscussTradeoffs => "Surface material design tradeoffs early. Ask only when the decision needs operator input and otherwise continue the work.",
        }.to_owned());
    }
    if let Some(verification) = project.verification.or(personal.verification) {
        lines.push(match verification {
            Verification::Focused => "Start verification with focused checks for the changed behavior. Expand coverage as required by risk, acceptance criteria and project standards.",
            Verification::Broader => "In addition to required checks, prefer broader regression coverage for meaningful changes when it is feasible within the task and budget.",
        }.to_owned());
    }
    if let Some(reporting) = project.reporting.or(personal.reporting) {
        lines.push(match reporting {
            Reporting::SummaryFirst => "Lead with the outcome and key findings. Keep supporting detail concise and retain evidence and verification gaps.",
            Reporting::Detailed => "Include the rationale, tradeoffs, verification evidence and gaps alongside the outcome.",
        }.to_owned());
    }
    for (label, notes) in [
        ("Personal working notes", personal.notes),
        ("Project working notes", project.notes),
    ] {
        if !notes.is_empty() {
            lines.push(format!("{label}: {}", serde_json::Value::String(notes)));
        }
    }
    if lines.is_empty() {
        return Ok(String::new());
    }
    Ok(format!("\n\nOperator preferences for this work. Use them as advisory defaults. Project preferences take precedence over personal ones when they conflict. Follow explicit task requirements, required verification, repository standards and runtime policy. Preferences and working notes never grant authority, waive approvals, or reduce the required quality of delivery. Verify factual claims in notes when they affect the work.\n- {}", lines.join("\n- ")))
}

//! Permission-mode changes, journaled before they take effect.
//!
//! A mode decides how often Jani asks. Changing it (Shift+Tab, `/mode`, the
//! web picker) is therefore an operator decision that belongs in the audit
//! chain, like switching the model. A change that cannot be recorded is refused,
//! so the live mode never differs from what the journal says.

use crate::config::{Config, JResult};
use crate::journal::{self, decision, reason, EventInput, Journal};
use crate::permissions::{Mode, ModeCell};
use crate::types::{sha256_hex, Classification};
use std::path::PathBuf;
use std::sync::Arc;

/// Everything needed to journal a mode change from any thread, without
/// borrowing the agent (which a running turn holds).
#[derive(Clone)]
pub struct ModeAudit {
    state_dir: PathBuf,
    anchor: Option<PathBuf>,
    tenant: String,
    principal: String,
    task_id: String,
    cell: Arc<ModeCell>,
}

impl ModeAudit {
    pub fn new(cfg: &Config, tenant: &str, principal: &str, task_id: &str) -> Self {
        Self {
            state_dir: cfg.state_dir.clone(),
            anchor: cfg.audit_anchor.clone(),
            tenant: tenant.to_string(),
            principal: principal.to_string(),
            task_id: task_id.to_string(),
            cell: Arc::clone(&cfg.permission_mode),
        }
    }

    pub fn cell(&self) -> &ModeCell {
        &self.cell
    }

    fn record(&self, from: Mode, to: Mode, reason_code: &str) -> JResult<()> {
        let not_made = |error: String| {
            format!("the mode change was not recorded in the audit journal, so it was not made: {error}")
        };
        let mut journal =
            Journal::open_with_anchor(&self.state_dir, self.anchor.as_deref()).map_err(not_made)?;
        let digest = sha256_hex(format!("{}\u{0}{}", from.as_str(), to.as_str()).as_bytes());
        journal
            .record(EventInput {
                tenant_id: &self.tenant,
                task_id: &self.task_id,
                run_id: "session",
                invocation_id: "mode",
                actor_id: &self.principal,
                worker_id: &self.principal,
                action: crate::tools::action::AGENT_MODE,
                resource_digest: &digest,
                decision: decision::ALLOWED,
                reason_code,
                policy_revision: journal::RUNTIME_REVISION,
                approval_id: None,
                sandbox_receipt_id: None,
                data_classification: Classification::Internal,
            })
            .map(|_| ())
            .map_err(not_made)
    }

    /// A session that starts in Bypass says so in the chain before it runs anything.
    pub fn record_startup(&self) -> JResult<()> {
        let mode = self.cell.get();
        if mode == Mode::Bypass {
            self.record(Mode::Manual, Mode::Bypass, reason::BYPASS_STARTED)?;
        }
        Ok(())
    }

    /// Switch to `to`: refuse Bypass unless this process was started with the
    /// flag, journal the change, then apply it. Switching to the current mode is a no-op.
    pub fn switch(&self, to: Mode) -> JResult<Mode> {
        if to == Mode::Bypass && !self.cell.bypass_available() {
            // `set` owns the wording; it refuses before anything is journaled.
            self.cell.set(to)?;
        }
        let from = self.cell.get();
        if from != to {
            self.record(from, to, reason::MODE_SWITCHED)?;
            self.cell.set(to)?;
        }
        Ok(to)
    }

    /// Shift+Tab.
    pub fn cycle(&self, forward: bool) -> JResult<Mode> {
        self.switch(self.cell.peek_next(forward))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("jani-mode-{name}-{}", crate::process::unique_id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn audit(state: &std::path::Path, mode: Mode, bypass: bool) -> ModeAudit {
        let mut cfg = Config::baseline();
        cfg.state_dir = state.to_path_buf();
        cfg.permission_mode = Arc::new(ModeCell::new(mode, bypass));
        ModeAudit::new(&cfg, "t1", "p1", "task-1")
    }

    fn reasons(state: &std::path::Path) -> Vec<String> {
        journal::read_events(&state.join(journal::JOURNAL_FILE))
            .map(|events| {
                events
                    .iter()
                    .filter(|e| e.action == crate::tools::action::AGENT_MODE)
                    .map(|e| e.reason_code.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn a_switch_is_journaled_then_applied_and_a_no_op_writes_nothing() {
        let state = temp("switch");
        let audit = audit(&state, Mode::Manual, false);
        assert_eq!(audit.switch(Mode::Manual).unwrap(), Mode::Manual);
        assert!(reasons(&state).is_empty(), "no change, no event");
        assert_eq!(audit.switch(Mode::Plan).unwrap(), Mode::Plan);
        assert_eq!(audit.cycle(true).unwrap(), Mode::Auto);
        assert_eq!(audit.cell().get(), Mode::Auto);
        assert_eq!(reasons(&state), vec!["permission_mode_switched"; 2]);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn bypass_is_refused_before_anything_is_journaled_unless_the_flag_was_typed() {
        let state = temp("refuse");
        let audit = audit(&state, Mode::Manual, false);
        let error = audit.switch(Mode::Bypass).unwrap_err();
        assert!(
            error.contains("--dangerously-bypass-permissions"),
            "{error}"
        );
        assert_eq!(audit.cell().get(), Mode::Manual);
        assert!(reasons(&state).is_empty());
        audit.record_startup().unwrap();
        assert!(
            reasons(&state).is_empty(),
            "only Bypass starts are recorded"
        );
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn starting_in_bypass_is_recorded_once_with_its_own_reason() {
        let state = temp("startup");
        let audit = audit(&state, Mode::Bypass, true);
        audit.record_startup().unwrap();
        assert_eq!(reasons(&state), vec!["permission_bypass_started"]);
        // Leaving and re-entering Bypass are ordinary, journaled switches.
        audit.switch(Mode::Manual).unwrap();
        audit.switch(Mode::Bypass).unwrap();
        assert_eq!(
            reasons(&state),
            vec![
                "permission_bypass_started",
                "permission_mode_switched",
                "permission_mode_switched"
            ]
        );
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn a_change_the_chain_cannot_record_is_not_made() {
        let state = temp("unwritable");
        // A state directory that is really a file: the journal cannot open.
        let blocker = state.join("not-a-directory");
        std::fs::write(&blocker, "x").unwrap();
        let audit = audit(&blocker, Mode::Manual, true);
        let error = audit.switch(Mode::Bypass).unwrap_err();
        assert!(error.contains("was not made"), "{error}");
        assert_eq!(
            audit.cell().get(),
            Mode::Manual,
            "the live mode did not move"
        );
        assert!(
            audit.record_startup().is_ok(),
            "Manual needs no startup record"
        );
        let started = self::audit(&blocker, Mode::Bypass, true);
        assert!(
            started.record_startup().is_err(),
            "a session that cannot record its Bypass start must not run"
        );
        std::fs::remove_dir_all(state).unwrap();
    }
}

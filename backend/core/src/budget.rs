use crate::policy::EffectiveLimits;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

/// State subdirectory holding one ledger file per task.
pub const BUDGETS_DIR: &str = "budgets";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSnapshot {
    #[serde(default)]
    pub tenant_id: String,
    pub task_id: String,
    pub tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub usd_spent: f64,
    pub started_at: u64,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_calls: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_usd: Option<f64>,
}

pub struct BudgetLedger {
    tenant_id: Option<String>,
    task_id: String,
    dir: PathBuf,
    lock: File,
    started_at: u64,
    max_tool_calls: Option<u32>,
    max_wall_seconds: Option<u64>,
    max_usd: Option<f64>,
    usd_per_1k_input: f64,
    usd_per_1k_output: f64,
    tool_calls: u32,
    input_tokens: u64,
    output_tokens: u64,
    usd_spent: f64,
}

fn safe_component(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn ledger_filename(tenant_id: Option<&str>, task_id: &str) -> String {
    let safe_task = safe_component(task_id);
    let prefix = match tenant_id {
        Some(tenant) if !tenant.is_empty() => format!("{}__{safe_task}", safe_component(tenant)),
        _ => safe_task,
    };
    let digest =
        crate::types::sha256_hex(format!("{}\0{task_id}", tenant_id.unwrap_or("")).as_bytes());
    if tenant_id.is_some() {
        format!("{prefix}-{}.json", &digest[..12])
    } else {
        format!("{prefix}.json")
    }
}

fn valid_non_negative_f64(value: f64, label: &str) -> Result<(), String> {
    if !value.is_finite() || value < 0.0 {
        return Err(format!("{label} must be finite and non-negative"));
    }
    Ok(())
}

impl BudgetLedger {
    /// Open the ledger for a task. Usage accumulated by earlier runs is
    /// reloaded so a restart cannot reset an exhausted budget, and persisted
    /// limits are intersected with the current limits so loosening policy
    /// never restores spent capacity.
    pub fn new(state_dir: &Path, task_id: &str, limits: &EffectiveLimits) -> Result<Self, String> {
        Self::open_scoped(state_dir, None, task_id, limits)
    }

    pub fn new_for_tenant(
        state_dir: &Path,
        tenant_id: &str,
        task_id: &str,
        limits: &EffectiveLimits,
    ) -> Result<Self, String> {
        if tenant_id.trim().is_empty() {
            return Err("budget ledger requires a non-empty tenantId".into());
        }
        Self::open_scoped(state_dir, Some(tenant_id), task_id, limits)
    }

    fn open_scoped(
        state_dir: &Path,
        tenant_id: Option<&str>,
        task_id: &str,
        limits: &EffectiveLimits,
    ) -> Result<Self, String> {
        valid_non_negative_f64(limits.usd_per_1k_input_tokens, "usdPer1kInputTokens")?;
        valid_non_negative_f64(limits.usd_per_1k_output_tokens, "usdPer1kOutputTokens")?;
        if let Some(max) = limits.max_usd {
            valid_non_negative_f64(max, "maxUsd")?;
        }
        let dir = state_dir.join(BUDGETS_DIR);
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create budget directory: {e}"))?;
        let filename = ledger_filename(tenant_id, task_id);
        let path = dir.join(&filename);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("lock"))
            .map_err(|e| format!("cannot open budget lock: {e}"))?;
        let mut ledger = Self {
            tenant_id: tenant_id.map(str::to_string),
            task_id: task_id.into(),
            dir,
            lock,
            started_at: crate::types::now_unix(),
            max_tool_calls: limits.max_tool_calls,
            max_wall_seconds: limits.max_wall_seconds,
            max_usd: limits.max_usd,
            usd_per_1k_input: limits.usd_per_1k_input_tokens,
            usd_per_1k_output: limits.usd_per_1k_output_tokens,
            tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            usd_spent: 0.0,
        };
        ledger
            .lock
            .lock()
            .map_err(|e| format!("cannot lock budget ledger: {e}"))?;
        let init_result = (|| {
            ledger.reload_locked()?;
            ledger.save_locked()
        })();
        let _ = ledger.lock.unlock();
        init_result?;
        Ok(ledger)
    }

    fn reload_locked(&mut self) -> Result<(), String> {
        let path = self.path();
        match fs::read_to_string(&path) {
            Ok(text) => {
                let stored: BudgetSnapshot = serde_json::from_str(&text)
                    .map_err(|e| format!("invalid budget ledger {}: {e}", path.display()))?;
                valid_non_negative_f64(stored.usd_spent, "stored usdSpent")?;
                if let Some(max) = stored.max_usd {
                    valid_non_negative_f64(max, "stored maxUsd")?;
                }
                self.tool_calls = stored.tool_calls;
                self.input_tokens = stored.input_tokens;
                self.output_tokens = stored.output_tokens;
                self.usd_spent = stored.usd_spent;
                if stored.started_at > 0 {
                    self.started_at = stored.started_at;
                }
                self.max_tool_calls = stricter(self.max_tool_calls, stored.max_tool_calls);
                self.max_wall_seconds = stricter(self.max_wall_seconds, stored.max_wall_seconds);
                self.max_usd = stricter_f64(self.max_usd, stored.max_usd);
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!(
                "cannot read budget ledger {}: {error}",
                path.display()
            )),
        }
    }

    /// Capture an owned budget job without opening files or taking a lock
    /// on the caller's executor. The worker opens an independent lock handle.
    /// The operation uses the normal locked reload/update methods. Dropping
    /// the waiter cannot undo a durable update that has already reached disk.
    pub fn worker_job(
        &self,
        operation: impl FnOnce(&mut Self) -> Result<(), String> + Send + 'static,
    ) -> impl FnOnce() -> Result<Self, String> + Send + 'static {
        let tenant_id = self.tenant_id.clone();
        let task_id = self.task_id.clone();
        let dir = self.dir.clone();
        let lock_path = self.path().with_extension("lock");
        let snapshot = self.snapshot();
        let usd_per_1k_input = self.usd_per_1k_input;
        let usd_per_1k_output = self.usd_per_1k_output;
        move || {
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .open(lock_path)
                .map_err(|e| format!("cannot reopen budget lock: {e}"))?;
            let mut ledger = Self {
                tenant_id,
                task_id,
                dir,
                lock,
                started_at: snapshot.started_at,
                max_tool_calls: snapshot.max_tool_calls,
                max_wall_seconds: snapshot.max_wall_seconds,
                max_usd: snapshot.max_usd,
                usd_per_1k_input,
                usd_per_1k_output,
                tool_calls: snapshot.tool_calls,
                input_tokens: snapshot.input_tokens,
                output_tokens: snapshot.output_tokens,
                usd_spent: snapshot.usd_spent,
            };
            operation(&mut ledger)?;
            Ok(ledger)
        }
    }

    pub fn tool_reservation_job(
        &self,
        count: u32,
    ) -> impl FnOnce() -> Result<Self, String> + Send + 'static {
        self.worker_job(move |ledger| ledger.reserve_tool_calls(count))
    }

    pub fn reserve_tool_call(&mut self) -> Result<(), String> {
        self.reserve_tool_calls(1)
    }

    /// All-or-nothing admission of a model batch, under the durable ledger lock.
    pub fn reserve_tool_calls(&mut self, count: u32) -> Result<(), String> {
        self.lock
            .lock()
            .map_err(|e| format!("cannot lock budget ledger: {e}"))?;
        let res = (|| {
            self.reload_locked()?;
            self.check_deadline()?;
            let next = self
                .tool_calls
                .checked_add(count)
                .ok_or("tool-call counter exhausted")?;
            if let Some(max) = self.max_tool_calls {
                if next > max {
                    return Err(format!("tool-call budget exhausted ({max})"));
                }
            }
            self.tool_calls = next;
            self.save_locked()
        })();
        let _ = self.lock.unlock();
        res
    }

    pub fn check_deadline(&self) -> Result<(), String> {
        if let Some(max) = self.max_wall_seconds {
            let elapsed = crate::types::now_unix().saturating_sub(self.started_at);
            if elapsed >= max {
                return Err(format!("task deadline exhausted ({max}s)"));
            }
        }
        Ok(())
    }

    pub fn check_tool_budget(&mut self) -> Result<(), String> {
        self.lock
            .lock()
            .map_err(|e| format!("cannot lock budget ledger: {e}"))?;
        let res = (|| {
            self.reload_locked()?;
            self.check_deadline()?;
            if let Some(max) = self.max_tool_calls {
                if self.tool_calls >= max {
                    return Err(format!("tool-call budget exhausted ({max})"));
                }
            }
            Ok(())
        })();
        let _ = self.lock.unlock();
        res
    }

    /// Re-read durable usage before admission, including before a fallback.
    pub fn refresh_model_budget(&mut self) -> Result<(), String> {
        self.lock
            .lock()
            .map_err(|e| format!("cannot lock budget ledger: {e}"))?;
        let result = (|| {
            self.reload_locked()?;
            self.check_model_budget()
        })();
        let _ = self.lock.unlock();
        result
    }

    /// Operator-declared fallback price must not exceed the rates used by this
    /// task's ledger. These rates are a configured estimate, not a billing API.
    pub fn check_provider_price(&self, input: f64, output: f64) -> Result<(), String> {
        valid_non_negative_f64(input, "fallback input rate")?;
        valid_non_negative_f64(output, "fallback output rate")?;
        if input > self.usd_per_1k_input || output > self.usd_per_1k_output {
            return Err("fallback price exceeds the task's configured accounting rates".into());
        }
        Ok(())
    }

    pub fn check_model_budget(&self) -> Result<(), String> {
        self.check_deadline()?;
        if let Some(max) = self.max_usd {
            if self.usd_spent >= max {
                return Err(format!("model budget exhausted (${max:.2})"));
            }
        }
        Ok(())
    }

    pub fn record_usage(&mut self, input_tokens: u64, output_tokens: u64) -> Result<(), String> {
        self.lock
            .lock()
            .map_err(|e| format!("cannot lock budget ledger: {e}"))?;
        let res = (|| {
            self.reload_locked()?;
            self.input_tokens = self.input_tokens.saturating_add(input_tokens);
            self.output_tokens = self.output_tokens.saturating_add(output_tokens);
            let delta = (input_tokens as f64 / 1000.0) * self.usd_per_1k_input
                + (output_tokens as f64 / 1000.0) * self.usd_per_1k_output;
            valid_non_negative_f64(delta, "computed usage delta")?;
            self.usd_spent += delta;
            valid_non_negative_f64(self.usd_spent, "usdSpent")?;
            self.save_locked()?;
            if let Some(max) = self.max_usd {
                if self.usd_spent > max {
                    return Err(format!(
                        "model budget exceeded: ${:.4} spent against ${max:.2}",
                        self.usd_spent
                    ));
                }
            }
            Ok(())
        })();
        let _ = self.lock.unlock();
        res
    }

    fn save_locked(&self) -> Result<(), String> {
        fs::create_dir_all(&self.dir)
            .map_err(|e| format!("cannot create budget directory: {e}"))?;
        let snapshot = self.snapshot();
        let path = self.path();
        let temp = path.with_extension(format!("tmp-{}", crate::process::unique_id()));
        fs::write(
            &temp,
            serde_json::to_vec_pretty(&snapshot).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        fs::rename(&temp, &path).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            tenant_id: self.tenant_id.clone().unwrap_or_default(),
            task_id: self.task_id.clone(),
            tool_calls: self.tool_calls,
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            usd_spent: self.usd_spent,
            started_at: self.started_at,
            updated_at: crate::types::now_unix(),
            max_tool_calls: self.max_tool_calls,
            max_wall_seconds: self.max_wall_seconds,
            max_usd: self.max_usd,
        }
    }

    fn path(&self) -> PathBuf {
        self.dir
            .join(ledger_filename(self.tenant_id.as_deref(), &self.task_id))
    }
}

fn stricter<T: Ord>(current: Option<T>, stored: Option<T>) -> Option<T> {
    match (current, stored) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (current, stored) => current.or(stored),
    }
}

fn stricter_f64(current: Option<f64>, stored: Option<f64>) -> Option<f64> {
    match (current, stored) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (current, stored) => current.or(stored),
    }
}

pub fn show(state_dir: &Path, task_id: &str) -> Result<Value, String> {
    let path = state_dir
        .join(BUDGETS_DIR)
        .join(ledger_filename(None, task_id));
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("no budget ledger for task '{task_id}': {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("invalid budget ledger: {e}"))
}

pub fn show_for_tenant(state_dir: &Path, tenant_id: &str, task_id: &str) -> Result<Value, String> {
    let scoped = state_dir
        .join(BUDGETS_DIR)
        .join(ledger_filename(Some(tenant_id), task_id));
    if scoped.is_file() {
        let text = fs::read_to_string(&scoped)
            .map_err(|e| format!("no budget ledger for task '{task_id}': {e}"))?;
        return serde_json::from_str(&text).map_err(|e| format!("invalid budget ledger: {e}"));
    }
    show(state_dir, task_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> EffectiveLimits {
        EffectiveLimits {
            max_tool_calls: Some(2),
            max_wall_seconds: Some(60),
            max_usd: Some(0.01),
            usd_per_1k_input_tokens: 1.0,
            usd_per_1k_output_tokens: 1.0,
            ..Default::default()
        }
    }

    #[test]
    fn owned_reservation_jobs_contend_on_independent_lock_handles() {
        let dir = std::env::temp_dir().join(format!(
            "jani-budget-worker-{}",
            crate::process::unique_id()
        ));
        let ledger = BudgetLedger::new(&dir, "worker", &limits()).unwrap();
        let jobs = (0..8)
            .map(|_| ledger.tool_reservation_job(1))
            .collect::<Vec<_>>();
        let threads = jobs.into_iter().map(std::thread::spawn).collect::<Vec<_>>();
        let successes = threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(Result::is_ok)
            .count();
        assert_eq!(successes, 2);
        assert_eq!(show(&dir, "worker").unwrap()["toolCalls"], 2);
        assert!(ledger.tool_reservation_job(1)().is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn batch_budget_is_atomic_and_persists_across_reopen() {
        let dir =
            std::env::temp_dir().join(format!("jani-budget-batch-{}", crate::process::unique_id()));
        let mut ledger = BudgetLedger::new(&dir, "batch", &limits()).unwrap();
        assert!(ledger.reserve_tool_calls(3).is_err());
        assert_eq!(show(&dir, "batch").unwrap()["toolCalls"], 0);
        ledger.reserve_tool_calls(2).unwrap();
        drop(ledger);
        let mut ledger = BudgetLedger::new(&dir, "batch", &limits()).unwrap();
        assert!(ledger.reserve_tool_calls(1).is_err());
        assert_eq!(show(&dir, "batch").unwrap()["toolCalls"], 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tool_call_and_model_budgets_are_hard_limits() {
        let dir = std::env::temp_dir().join(format!("jani-budget-{}", crate::process::unique_id()));
        let mut ledger = BudgetLedger::new(&dir, "task-1", &limits()).unwrap();
        ledger.reserve_tool_call().unwrap();
        ledger.reserve_tool_call().unwrap();
        assert!(ledger.reserve_tool_call().is_err());
        assert!(ledger.record_usage(20, 0).is_err());
        let shown = show(&dir, "task-1").unwrap();
        assert_eq!(shown["toolCalls"], 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reopening_a_ledger_preserves_usage_and_tighter_limits() {
        let dir = std::env::temp_dir().join(format!("jani-budget-{}", crate::process::unique_id()));
        {
            let mut ledger = BudgetLedger::new(&dir, "task-2", &limits()).unwrap();
            ledger.reserve_tool_call().unwrap();
            ledger.record_usage(2, 0).unwrap();
        }
        let mut looser = limits();
        looser.max_tool_calls = Some(50);
        looser.max_usd = Some(10.0);
        let mut reopened = BudgetLedger::new(&dir, "task-2", &looser).unwrap();
        // The persisted cap of two calls still applies after a policy change.
        reopened.reserve_tool_call().unwrap();
        assert!(reopened.reserve_tool_call().is_err());
        let shown = show(&dir, "task-2").unwrap();
        assert_eq!(shown["toolCalls"], 2);
        assert_eq!(shown["inputTokens"], 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_ledgers_fail_closed() {
        let dir = std::env::temp_dir().join(format!("jani-budget-{}", crate::process::unique_id()));
        let ledger_dir = dir.join("budgets");
        fs::create_dir_all(&ledger_dir).unwrap();
        fs::write(ledger_dir.join("task-3.json"), b"{not json").unwrap();
        assert!(BudgetLedger::new(&dir, "task-3", &limits()).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn persisted_deadline_survives_restart() {
        let dir = std::env::temp_dir().join(format!("jani-budget-{}", crate::process::unique_id()));
        fs::create_dir_all(dir.join("budgets")).unwrap();
        fs::write(
            dir.join("budgets/task-4.json"),
            serde_json::to_vec(&BudgetSnapshot {
                tenant_id: String::new(),
                task_id: "task-4".into(),
                tool_calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                usd_spent: 0.0,
                started_at: crate::types::now_unix().saturating_sub(120),
                updated_at: crate::types::now_unix(),
                max_tool_calls: Some(2),
                max_wall_seconds: Some(60),
                max_usd: Some(0.01),
            })
            .unwrap(),
        )
        .unwrap();
        let ledger = BudgetLedger::new(&dir, "task-4", &limits()).unwrap();
        assert!(ledger.check_deadline().is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tenant_scoped_ledgers_do_not_collide_across_tenants() {
        let dir = std::env::temp_dir().join(format!("jani-budget-{}", crate::process::unique_id()));
        let mut a = BudgetLedger::new_for_tenant(&dir, "tenant-a", "task-1", &limits()).unwrap();
        let mut b = BudgetLedger::new_for_tenant(&dir, "tenant-b", "task-1", &limits()).unwrap();
        a.reserve_tool_call().unwrap();
        a.reserve_tool_call().unwrap();
        assert!(a.reserve_tool_call().is_err());
        b.reserve_tool_call().unwrap();
        let shown_a = show_for_tenant(&dir, "tenant-a", "task-1").unwrap();
        let shown_b = show_for_tenant(&dir, "tenant-b", "task-1").unwrap();
        assert_eq!(shown_a["toolCalls"], 2);
        assert_eq!(shown_b["toolCalls"], 1);
        let _ = fs::remove_dir_all(dir);
    }
}

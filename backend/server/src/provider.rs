//! Process-local provider capacity and health, scoped to credential + endpoint.
//! Never expose the credential fingerprint or let provider replies choose routes.
use crate::config::{JResult, ModelChoice};
use jani_core::authority::AuthorityWindow;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_PROVIDERS: usize = 256;
/// Providers keyed by (endpoint authority, keyed credential fingerprint).
type ProviderRegistry = HashMap<(String, u64), Arc<Provider>>;
const MAX_FALLBACKS: usize = 8;
const COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fallback {
    pub profile: String,
    pub region: String,
    pub provider_class: String,
    pub usd_per_1k_input: f64,
    pub usd_per_1k_output: f64,
}

pub fn fallbacks() -> JResult<Vec<Fallback>> {
    let raw = match std::env::var("JANI_PROVIDER_FALLBACKS") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(vec![]),
        Err(error) => return Err(error.to_string()),
    };
    if raw.len() > 16384 {
        return Err("provider fallback configuration too large".into());
    }
    let routes: Vec<Fallback> =
        serde_json::from_str(&raw).map_err(|_| "invalid JANI_PROVIDER_FALLBACKS JSON")?;
    if routes.len() > MAX_FALLBACKS {
        return Err("at most eight fallback profiles are supported".into());
    }
    Ok(routes)
}

#[derive(Default)]
struct Health {
    successes: u64,
    failures: u64,
    rate_limits: u64,
    last_latency_ms: Option<u64>,
    cooldown_until: Option<Instant>,
}

pub struct Provider {
    slots: Arc<Semaphore>,
    health: Mutex<Health>,
    limit: usize,
}

impl Provider {
    fn new(limit: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit)),
            health: Mutex::new(Health::default()),
            limit,
        }
    }

    pub fn for_choice(choice: &ModelChoice) -> JResult<Arc<Self>> {
        // Providers are shared per (endpoint, credential). The credential is never
        // stored or hashed with a fixed algorithm: it is folded into a fingerprint
        // keyed by a per-process random seed, so the registry key cannot be
        // recomputed or compared outside this process. A collision would only
        // make two credentials on the same endpoint share one concurrency limit.
        static REGISTRY: OnceLock<Mutex<ProviderRegistry>> = OnceLock::new();
        static SEED: OnceLock<RandomState> = OnceLock::new();
        static LIMIT: OnceLock<JResult<usize>> = OnceLock::new();
        let limit = LIMIT
            .get_or_init(|| match std::env::var("JANI_PROVIDER_CONCURRENCY") {
                Ok(value) => value
                    .parse::<usize>()
                    .ok()
                    .filter(|v| (1..=128).contains(v))
                    .ok_or_else(|| "JANI_PROVIDER_CONCURRENCY must be in 1..=128".into()),
                Err(std::env::VarError::NotPresent) => Ok(8),
                Err(error) => Err(error.to_string()),
            })
            .clone()?;
        let key = (
            crate::net::url_authority(&choice.api_base).to_string(),
            SEED.get_or_init(RandomState::new)
                .hash_one(choice.api_key().unwrap_or("")),
        );
        let mut registry = REGISTRY
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .map_err(|_| "provider registry poisoned")?;
        if let Some(provider) = registry.get(&key) {
            return Ok(provider.clone());
        }
        if registry.len() >= MAX_PROVIDERS {
            return Err("provider registry capacity exhausted".into());
        }
        let provider = Arc::new(Self::new(limit));
        registry.insert(key, provider.clone());
        Ok(provider)
    }

    pub fn cooling(&self) -> JResult<bool> {
        let health = self.health.lock().map_err(|_| "provider health poisoned")?;
        Ok(health
            .cooldown_until
            .is_some_and(|until| until > Instant::now()))
    }

    pub async fn admit(
        &self,
        cancelled: Option<&AtomicBool>,
        authority: AuthorityWindow,
    ) -> JResult<OwnedSemaphorePermit> {
        let check = || {
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Err("MODEL_CANCELLED".to_string());
            }
            authority.require_current().map_err(|e| e.to_string())
        };
        let pending = self.slots.clone().acquire_owned();
        tokio::pin!(pending);
        loop {
            check()?;
            tokio::select! {
                permit = &mut pending => {
                    let permit = permit.map_err(|_| "provider capacity closed")?;
                    check()?;
                    return Ok(permit);
                },
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }

    pub fn observe(
        &self,
        result: &JResult<crate::model::ModelReply>,
        elapsed: Duration,
    ) -> JResult<()> {
        let mut h = self.health.lock().map_err(|_| "provider health poisoned")?;
        h.last_latency_ms = Some(elapsed.as_millis().min(u128::from(u64::MAX)) as u64);
        match result {
            Ok(_) => h.successes = h.successes.saturating_add(1),
            Err(error) if error == crate::model::RATE_LIMITED => {
                h.rate_limits = h.rate_limits.saturating_add(1);
                h.cooldown_until = Some(Instant::now() + COOLDOWN);
            }
            Err(error) if error == "MODEL_CANCELLED" => {}
            Err(_) => h.failures = h.failures.saturating_add(1),
        }
        Ok(())
    }

    pub fn snapshot(&self) -> JResult<Value> {
        let h = self.health.lock().map_err(|_| "provider health poisoned")?;
        Ok(json!({
            "successes": h.successes, "failures": h.failures, "rateLimits": h.rate_limits,
            "lastLatencyMs": h.last_latency_ms, "cooling": h.cooldown_until.is_some_and(|until| until > Instant::now()),
            "capacity": self.limit, "inFlight": self.limit.saturating_sub(self.slots.available_permits()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn capacity_is_cancellable_and_rate_limit_opens_cooldown() {
        let provider = Provider::new(1);
        let held = provider
            .admit(None, AuthorityWindow::default())
            .await
            .unwrap();
        let cancelled = AtomicBool::new(true);
        assert!(provider
            .admit(Some(&cancelled), AuthorityWindow::default())
            .await
            .is_err());
        assert_eq!(provider.snapshot().unwrap()["inFlight"], 1);
        drop(held);
        provider
            .observe(
                &Err(crate::model::RATE_LIMITED.into()),
                Duration::from_millis(3),
            )
            .unwrap();
        assert!(provider.cooling().unwrap());
        assert_eq!(provider.snapshot().unwrap()["rateLimits"], 1);
        assert_eq!(provider.snapshot().unwrap()["inFlight"], 0);
    }
}

//! Shared bounded blocking I/O lane and asynchronous SQLite task-store adapter.
//! No database connection or mutex guard is held across an await.
use crate::config::JResult;
use jani_store::tasks::{TaskCheckpoint, TaskStore};
use serde_json::Value;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tokio::sync::Semaphore;

fn pool() -> JResult<Arc<Semaphore>> {
    static POOL: OnceLock<JResult<Arc<Semaphore>>> = OnceLock::new();
    POOL.get_or_init(|| {
        let limit = match std::env::var("JANI_STORAGE_WORKERS") {
            Ok(value) => value
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=128).contains(n))
                .ok_or("JANI_STORAGE_WORKERS must be in 1..=128")?,
            Err(std::env::VarError::NotPresent) => 16,
            Err(error) => return Err(error.to_string()),
        };
        Ok(Arc::new(Semaphore::new(limit)))
    })
    .clone()
}

async fn blocking<T: Send + 'static>(
    slots: Arc<Semaphore>,
    f: impl FnOnce() -> JResult<T> + Send + 'static,
) -> JResult<T> {
    let permit = slots
        .acquire_owned()
        .await
        .map_err(|_| "storage worker pool closed")?;
    tokio::task::spawn_blocking(move || {
        // Keep the permit until the work finishes, even if the waiter disappears.
        let _permit = permit;
        f()
    })
    .await
    .map_err(|error| format!("storage worker failed: {error}"))?
}

/// Shared bounded lane for synchronous filesystem, policy and durable I/O.
pub(crate) async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> JResult<T> + Send + 'static,
) -> JResult<T> {
    blocking(pool()?, f).await
}

pub struct AsyncTaskStore {
    inner: Arc<Mutex<TaskStore>>,
    slots: Arc<Semaphore>,
}

impl AsyncTaskStore {
    pub async fn open(path: &Path) -> JResult<Self> {
        let slots = pool()?;
        let path = path.to_owned();
        let store = blocking(slots.clone(), move || TaskStore::open(&path)).await?;
        Ok(Self {
            inner: Arc::new(Mutex::new(store)),
            slots,
        })
    }

    async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut TaskStore) -> JResult<T> + Send + 'static,
    ) -> JResult<T> {
        let inner = self.inner.clone();
        blocking(self.slots.clone(), move || {
            let mut store = inner.lock().map_err(|_| "task store poisoned")?;
            f(&mut store)
        })
        .await
    }

    pub async fn checkpoint(&self, cp: TaskCheckpoint) -> JResult<()> {
        self.call(move |store| {
            store.checkpoint(
                &cp.tenant,
                &cp.task_id,
                cp.epoch,
                &cp.status,
                cp.run_id.as_deref(),
                cp.approval_id.as_deref(),
                &cp.principal,
                &cp.purpose,
                &cp.workspace,
                &cp.messages,
            )
        })
        .await
    }

    pub async fn mcp_boundary(
        &self,
        cp: TaskCheckpoint,
        binding: String,
        verified_batch: bool,
    ) -> JResult<()> {
        self.call(move |store| store.mcp_boundary(&cp, &binding, verified_batch))
            .await
    }

    pub async fn mcp_graph(
        &self,
        tenant: &str,
        task: &str,
        epoch: u64,
    ) -> JResult<Option<jani_store::tasks::GraphCheckpoint>> {
        let (tenant, task) = (tenant.to_owned(), task.to_owned());
        self.call(move |store| store.mcp_graph(&tenant, &task, epoch))
            .await
    }

    pub async fn mcp_begin_graph(
        &self,
        cp: TaskCheckpoint,
        binding: String,
        graph: jani_store::tasks::GraphCheckpoint,
    ) -> JResult<()> {
        self.call(move |store| store.mcp_begin_graph(&cp, &binding, &graph))
            .await
    }

    pub async fn mcp_graph_node(
        &self,
        tenant: &str,
        task: &str,
        epoch: u64,
        digest: &str,
        index: usize,
        next: jani_store::tasks::GraphNodeState,
    ) -> JResult<()> {
        let (tenant, task, digest) = (tenant.to_owned(), task.to_owned(), digest.to_owned());
        self.call(move |store| store.mcp_graph_node(&tenant, &task, epoch, &digest, index, next))
            .await
    }

    pub async fn mcp_begin_batch(
        &self,
        tenant: &str,
        task: &str,
        epoch: u64,
        binding: &str,
    ) -> JResult<()> {
        let (tenant, task, binding) = (tenant.to_owned(), task.to_owned(), binding.to_owned());
        self.call(move |store| store.mcp_begin_batch(&tenant, &task, epoch, &binding))
            .await
    }

    pub async fn require_epoch(&self, tenant: &str, task: &str, epoch: u64) -> JResult<()> {
        let (tenant, task) = (tenant.to_owned(), task.to_owned());
        self.call(move |store| store.require_epoch(&tenant, &task, epoch))
            .await
    }

    pub async fn record_step(
        &self,
        tenant: &str,
        task: &str,
        epoch: u64,
        step: usize,
        kind: &str,
        payload: Value,
    ) -> JResult<()> {
        let (tenant, task, kind) = (tenant.to_owned(), task.to_owned(), kind.to_owned());
        self.call(move |store| store.record_step(&tenant, &task, epoch, step, &kind, &payload))
            .await
    }

    /// The legacy broker still owns a synchronous transactional effect path.
    /// This guard must be obtained and dropped inside a scoped blocking section.
    pub fn broker_store(&self) -> JResult<MutexGuard<'_, TaskStore>> {
        self.inner.lock().map_err(|_| "task store poisoned".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test(flavor = "current_thread")]
    async fn shared_worker_lane_does_not_stall_single_thread_executor() {
        let (started, seen) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let worker = tokio::spawn(run_blocking(move || {
            started.send(()).map_err(|_| "fixture receiver dropped")?;
            wait.recv_timeout(Duration::from_secs(3))
                .map_err(|e| e.to_string())?;
            Ok(42)
        }));
        seen.await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!worker.is_finished());
        release.send(()).unwrap();
        assert_eq!(worker.await.unwrap().unwrap(), 42);
        assert_eq!(run_blocking(|| Ok(7)).await.unwrap(), 7);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bounded_workers_do_not_block_executor_and_hold_permit_until_finish() {
        let slots = Arc::new(Semaphore::new(1));
        let active = Arc::new(AtomicUsize::new(0));
        let (started, seen) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let first = tokio::spawn(blocking(slots.clone(), {
            let active = active.clone();
            move || {
                active.fetch_add(1, Ordering::SeqCst);
                let _ = started.send(());
                wait.recv_timeout(Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            }
        }));
        seen.await.unwrap();
        first.abort();
        let second = tokio::spawn(blocking(slots.clone(), {
            let active = active.clone();
            move || {
                assert_eq!(active.load(Ordering::SeqCst), 0);
                Ok(42)
            }
        }));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!second.is_finished());
        assert_eq!(slots.available_permits(), 0);
        release.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), second)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            42
        );
    }
}

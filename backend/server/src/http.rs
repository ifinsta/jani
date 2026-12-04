//! Shared defaults for the crate's outbound HTTP transports. Every client
//! refuses redirects: credentials and update payloads must never be replayed
//! against a host other than the configured origin.

use reqwest::blocking::{Client, ClientBuilder};
use reqwest::redirect;
use std::time::Duration;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

pub fn client_builder() -> ClientBuilder {
    Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(redirect::Policy::none())
}

/// Same redirect and connect-timeout policy for cooperative network I/O.
pub fn async_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(redirect::Policy::none())
}

use crate::config::JResult;
use std::future::Future;
use std::sync::OnceLock;

// A single bounded compatibility runtime for synchronous CLI/TUI callers.
// Async consumers call the async methods directly; nesting runtimes is refused.
pub(crate) fn legacy_block_on<T>(future: impl Future<Output = JResult<T>>) -> JResult<T> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err("use the async transport API inside an async runtime".into());
    }
    let runtime = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            // The web workspace runs whole turns on these threads. The 2 MiB a
            // spawned thread gets by default overflowed on Windows (debug
            // builds), so give them what the main thread has.
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())
    });
    runtime.as_ref().map_err(Clone::clone)?.block_on(future)
}

use crate::budget::BudgetLedger;
use crate::config::{Config, JResult, ModelChoice};
use crate::data::{Governance, ModelSink};
use crate::model::{ChatModel, ModelDelta, ModelReply, Stop};
use crate::provider::{Fallback, Provider};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

const PREVIEW_TEXT: &str = "assistant-stream";
/// Present on a returned message whose reply was cut off by a limit.
pub const TRUNCATED: &str = "jani_truncated";
const PREVIEW_REASONING: &str = "assistant-reasoning";

/// Buffers streamed text until it can be inspected. Only complete lines are
/// released, and an unterminated private-key block is held from its header, so a
/// partial secret is never shown before redaction can run.
#[derive(Default)]
struct Preview {
    raw: String,
    released: String,
    checked: usize,
}

impl Preview {
    fn push(&mut self, chunk: &str) {
        self.raw.push_str(chunk);
    }

    fn release(
        &mut self,
        inspect: impl Fn(&str) -> JResult<String>,
        final_flush: bool,
    ) -> JResult<Option<String>> {
        // Inspection scans the whole buffered answer, so defer it until a new
        // line can actually be released instead of re-scanning every token.
        if !final_flush && !self.raw[self.checked..].contains('\n') {
            return Ok(None);
        }
        self.checked = self.raw.len();
        let raw = match pem_hold_start(&self.raw) {
            Some(hold) => &self.raw[..hold],
            None => &self.raw,
        };
        let inspected = inspect(raw)?;
        if !inspected.starts_with(&self.released) {
            return Err("stream preview changed after release".into());
        }
        let emitted = self.released.len();
        if !final_flush && !inspected[emitted..].contains('\n') {
            return Ok(None);
        }
        let mut cut = if final_flush {
            inspected.len()
        } else {
            inspected.rfind('\n').map(|index| index + 1).unwrap_or(0)
        }
        .max(emitted)
        .min(inspected.len());
        while cut > emitted && !inspected.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(hold) = pem_hold_start(&inspected[emitted..cut]) {
            cut = emitted + hold;
            while cut > emitted && !inspected.is_char_boundary(cut) {
                cut -= 1;
            }
        }
        if cut <= emitted {
            return Ok(None);
        }
        let chunk = inspected[emitted..cut].to_string();
        self.released.push_str(&chunk);
        Ok(Some(chunk))
    }
}

fn pem_hold_start(text: &str) -> Option<usize> {
    let mut cursor = 0;
    while let Some(offset) = text[cursor..].find(crate::data::PEM_BEGIN) {
        let begin = cursor + offset;
        let label_start = begin + crate::data::PEM_BEGIN.len();
        let header = text[label_start..].split('\n').next().unwrap_or_default();
        let Some(label_len) = header.find("-----") else {
            return Some(begin);
        };
        let label = &header[..label_len];
        cursor = label_start + label_len + 5;
        if label.ends_with("PRIVATE KEY")
            && label
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b' ')
        {
            let end = format!("{}{}-----", crate::data::PEM_END, label);
            let Some(close) = text[cursor..].find(&end) else {
                return Some(begin);
            };
            cursor += close + end.len();
        }
    }
    None
}

/// The only component allowed to see provider credentials and to transmit model
/// context. Every request is redacted and authorized by the data governance kernel
/// before it leaves the process.
struct Route {
    model: ChatModel,
    sink: ModelSink,
    provider: Arc<Provider>,
    fallback_price: Option<(f64, f64)>,
}

/// Where a model request that failed went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelFault {
    /// The provider was unreachable, busy or failed.
    Provider,
    /// The provider refused the request itself, so sending it again would too.
    Rejected,
    Budget,
    /// A security, data or authority rule refused the request or the reply.
    Blocked,
}

/// A status that says the request, not the provider, is at fault.
fn classify(error: &str) -> Option<ModelFault> {
    if error == crate::model::CANCELLED {
        return None;
    }
    let rejected = ["model HTTP 400 ", "model HTTP 413 ", "model HTTP 422 "]
        .iter()
        .any(|status| error.starts_with(status));
    Some(if rejected {
        ModelFault::Rejected
    } else {
        ModelFault::Provider
    })
}

pub struct ModelGateway<'a> {
    /// Whether any request has left, and where the latest one failed.
    sent: std::sync::atomic::AtomicBool,
    fault: std::sync::Mutex<Option<ModelFault>>,
    routes: Vec<Route>,
    managed: bool,
    governance: &'a Governance,
    authority: jani_core::authority::AuthorityWindow,
    prompt_tokens: std::sync::atomic::AtomicU64,
    /// Where kept images are, when this run may send them.
    images: Option<std::path::PathBuf>,
    operator_guidance: String,
}

fn provider_from_base(base: &str) -> String {
    let authority = crate::net::url_authority(base);
    if authority.is_empty() {
        "openai-compatible".into()
    } else {
        authority.to_string()
    }
}

impl<'a> ModelGateway<'a> {
    pub fn new(
        cfg: &Config,
        choice: &ModelChoice,
        governance: &'a Governance,
        authority: jani_core::authority::AuthorityWindow,
    ) -> JResult<Self> {
        Self::with_fallbacks(
            cfg,
            choice,
            governance,
            authority,
            crate::provider::fallbacks()?,
        )
    }

    pub fn use_effort(&mut self, effort: Arc<crate::model::EffortSettings>) {
        self.routes[0].model.use_effort(effort);
    }

    pub fn use_operator_guidance(&mut self, guidance: String) {
        self.operator_guidance = guidance;
    }

    fn with_fallbacks(
        cfg: &Config,
        choice: &ModelChoice,
        governance: &'a Governance,
        authority: jani_core::authority::AuthorityWindow,
        fallbacks: Vec<Fallback>,
    ) -> JResult<Self> {
        let managed = !fallbacks.is_empty();
        let make_route = |choice: &ModelChoice, region: &str, class: &str| -> JResult<Route> {
            crate::config::validate_api_base(&choice.api_base)?;
            let model = ChatModel::new(choice, authority)?;
            Ok(Route {
                model: if managed {
                    model.strict_attempt()
                } else {
                    model
                },
                sink: ModelSink {
                    provider: provider_from_base(&choice.api_base),
                    model: choice.model.clone(),
                    provider_class: class.to_owned(),
                    region: region.to_owned(),
                },
                provider: Provider::for_choice(choice)?,
                fallback_price: None,
            })
        };
        let mut routes = vec![make_route(
            choice,
            &cfg.provider_region,
            &cfg.provider_class,
        )?];
        let mut seen = std::collections::HashSet::new();
        for fallback in fallbacks {
            if !seen.insert(fallback.profile.clone()) {
                return Err("duplicate fallback profile".into());
            }
            if fallback.region != cfg.provider_region
                || fallback.provider_class != cfg.provider_class
            {
                return Err("fallback must match the selected provider region and class".into());
            }
            let candidate = cfg
                .model_choices
                .iter()
                .find(|c| c.label == fallback.profile)
                .ok_or_else(|| format!("unknown fallback model profile '{}'", fallback.profile))?;
            // An operator may switch the primary to one of the configured fallbacks.
            if candidate.label == choice.label {
                continue;
            }
            if candidate.protocol != choice.protocol
                || candidate.max_output_tokens > choice.max_output_tokens
            {
                return Err(
                    "fallback must use the same protocol and no greater output limit".into(),
                );
            }
            let mut route = make_route(candidate, &fallback.region, &fallback.provider_class)?;
            route.fallback_price = Some((fallback.usd_per_1k_input, fallback.usd_per_1k_output));
            if routes
                .iter()
                .any(|r| Arc::ptr_eq(&r.provider, &route.provider))
            {
                return Err(
                    "fallback must use distinct provider capacity (endpoint or credential)".into(),
                );
            }
            routes.push(route);
        }
        Ok(Self {
            sent: Default::default(),
            fault: Default::default(),
            routes,
            managed,
            governance,
            authority,
            prompt_tokens: Default::default(),
            images: (!cfg.governed() && cfg.vision != Some(false)).then(|| cfg.state_dir.clone()),
            operator_guidance: String::new(),
        })
    }

    /// Whether any request of this gateway reached a provider.
    pub fn sent(&self) -> bool {
        self.sent.load(Ordering::SeqCst)
    }

    /// Where the latest request failed, if it did and was not cancelled.
    pub fn fault(&self) -> Option<ModelFault> {
        self.fault.lock().ok().and_then(|fault| *fault)
    }

    fn set_fault(&self, to: Option<ModelFault>) {
        if let Ok(mut fault) = self.fault.lock() {
            *fault = to;
        }
    }

    fn blame<T>(&self, on: ModelFault, result: JResult<T>) -> JResult<T> {
        if result.is_err() {
            self.set_fault(Some(on));
        }
        result
    }

    fn current(&self) -> JResult<()> {
        self.blame(
            ModelFault::Blocked,
            self.authority.require_current().map_err(|e| e.to_string()),
        )
    }

    async fn finish_reply(&self, reply: ModelReply, budget: &mut BudgetLedger) -> JResult<Value> {
        let (input, output) = (reply.prompt_tokens, reply.completion_tokens);
        self.prompt_tokens.store(input, Ordering::SeqCst);
        let spent = crate::async_store::run_blocking(
            budget.worker_job(move |ledger| ledger.record_usage(input, output)),
        )
        .await;
        *budget = self.blame(ModelFault::Budget, spent)?;
        self.current()?;
        let message = self.blame(ModelFault::Blocked, self.accept(reply.message, reply.stop))?;
        self.current()?;
        Ok(message)
    }

    /// Inspect a finished reply, refuse a filtered one and mark a cut-off one.
    /// Both transports end here.
    fn accept(&self, mut message: Value, stop: Stop) -> JResult<Value> {
        if stop == Stop::Filtered {
            return Err("the provider's content filter stopped the reply".into());
        }
        self.inspect_reply_message(&mut message)?;
        if let Some(object) = message.as_object_mut() {
            // Only this runtime says a reply was cut off.
            object.remove(TRUNCATED);
            if stop == Stop::Length {
                // Taken off again by the agent before the message joins history.
                object.insert(TRUNCATED.into(), Value::Bool(true));
            }
        }
        Ok(message)
    }

    /// Input tokens the provider reported for the latest reply; 0 if unknown.
    pub fn last_prompt_tokens(&self) -> u64 {
        self.prompt_tokens.load(Ordering::SeqCst)
    }

    pub async fn complete(
        &self,
        messages: &[Value],
        tools: &[Value],
        budget: &mut BudgetLedger,
        cancelled: Option<&AtomicBool>,
    ) -> JResult<Value> {
        self.complete_choosing(messages, tools, "auto", budget, cancelled)
            .await
    }

    /// The closing handoff of a turn: same governance, budget and egress checks,
    /// but the model may not call tools.
    pub async fn complete_without_tools(
        &self,
        messages: &[Value],
        tools: &[Value],
        budget: &mut BudgetLedger,
        cancelled: Option<&AtomicBool>,
    ) -> JResult<Value> {
        self.complete_choosing(messages, tools, "none", budget, cancelled)
            .await
    }

    fn inspect_reply_message(&self, message: &mut Value) -> JResult<()> {
        // Reasoning is part of the provider continuation protocol, not a
        // policy exemption. Refuse if it cannot be retained byte-for-byte
        // after inspection rather than silently replaying changed reasoning.
        if let Some(reasoning) = message.get("reasoning_content").and_then(Value::as_str) {
            if pem_hold_start(reasoning).is_some() {
                return Err("model reasoning ended inside a private key block".into());
            }
            let inspected = self
                .governance
                .inspect_model_output(reasoning, PREVIEW_REASONING)?;
            if inspected != reasoning {
                return Err("model reasoning requires redaction; continuation blocked".into());
            }
        }
        if let Some(content) = message.get("content").and_then(Value::as_str) {
            if pem_hold_start(content).is_some() {
                return Err("model output ended inside an unterminated private key block".into());
            }
            let inspected = self
                .governance
                .inspect_model_output(content, "assistant-message")?;
            if let Some(object) = message.as_object_mut() {
                object.insert("content".into(), Value::String(inspected));
            }
        }
        if let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut) {
            for call in calls {
                if let Some(args) = call
                    .pointer("/function/arguments")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                {
                    if pem_hold_start(&args).is_some() {
                        return Err(
                            "tool call arguments ended inside an unterminated private key block"
                                .into(),
                        );
                    }
                    let inspected = self
                        .governance
                        .inspect_model_output(&args, "assistant-tool-arguments")?;
                    if let Some(func) = call.get_mut("function").and_then(Value::as_object_mut) {
                        func.insert("arguments".into(), Value::String(inspected));
                    }
                }
            }
        }
        Ok(())
    }

    async fn complete_choosing(
        &self,
        messages: &[Value],
        tools: &[Value],
        tool_choice: &str,
        budget: &mut BudgetLedger,
        cancelled: Option<&AtomicBool>,
    ) -> JResult<Value> {
        self.set_fault(None);
        if cancelled.is_some_and(|token| token.load(Ordering::SeqCst)) {
            return Err(crate::model::CANCELLED.into());
        }
        let (redacted, envelopes) = self.blame(
            ModelFault::Blocked,
            self.governance
                .prepare_model_request_with_system_suffix(messages, &self.operator_guidance),
        )?;
        let redacted = crate::images::expand(messages, redacted, self.images.as_deref());
        for route in &self.routes {
            self.blame(
                ModelFault::Blocked,
                self.governance
                    .authorize_model_egress(&envelopes, &route.sink),
            )?;
            if self.managed && self.blame(ModelFault::Provider, route.provider.cooling())? {
                continue;
            }
            let admitted = route.provider.admit(cancelled, self.authority).await;
            let _permit = self.blame(ModelFault::Provider, admitted)?;
            // A different request may have received a rate limit while we waited.
            if self.managed && self.blame(ModelFault::Provider, route.provider.cooling())? {
                continue;
            }
            let price = route.fallback_price;
            let affordable = crate::async_store::run_blocking(budget.worker_job(move |ledger| {
                ledger.refresh_model_budget()?;
                if let Some((input, output)) = price {
                    ledger.check_provider_price(input, output)?;
                }
                Ok(())
            }))
            .await;
            *budget = self.blame(ModelFault::Budget, affordable)?;
            self.current()?;
            if cancelled.is_some_and(|token| token.load(Ordering::SeqCst)) {
                return Err(crate::model::CANCELLED.into());
            }
            self.sent.store(true, Ordering::SeqCst);
            let started = Instant::now();
            let outcome = route
                .model
                .complete_with_async(&redacted, tools, tool_choice, cancelled)
                .await;
            let _ = route.provider.observe(&outcome, started.elapsed());
            match outcome {
                Ok(reply) => return self.finish_reply(reply, budget).await,
                Err(error) if self.managed && error == crate::model::RATE_LIMITED => continue,
                Err(error) => {
                    self.set_fault(classify(&error));
                    return Err(error);
                }
            }
        }
        self.set_fault(Some(ModelFault::Provider));
        Err("all configured provider routes are rate-limited or cooling down".into())
    }

    /// Streams inspected previews of the answer and reasoning while the model
    /// works. Only complete lines are released after output inspection, so a
    /// partial secret is never displayed; the final message is inspected whole.
    pub async fn complete_streaming(
        &self,
        messages: &[Value],
        tools: &[Value],
        budget: &mut BudgetLedger,
        on_delta: &mut (dyn FnMut(ModelDelta) -> JResult<()> + Send),
        cancelled: Option<&AtomicBool>,
    ) -> JResult<Value> {
        self.set_fault(None);
        if cancelled.is_some_and(|token| token.load(Ordering::SeqCst)) {
            return Err(crate::model::CANCELLED.into());
        }
        let (redacted, envelopes) = self.blame(
            ModelFault::Blocked,
            self.governance
                .prepare_model_request_with_system_suffix(messages, &self.operator_guidance),
        )?;
        let redacted = crate::images::expand(messages, redacted, self.images.as_deref());
        for route in &self.routes {
            self.blame(
                ModelFault::Blocked,
                self.governance
                    .authorize_model_egress(&envelopes, &route.sink),
            )?;
            if self.managed && self.blame(ModelFault::Provider, route.provider.cooling())? {
                continue;
            }
            let admitted = route.provider.admit(cancelled, self.authority).await;
            let _permit = self.blame(ModelFault::Provider, admitted)?;
            if self.managed && self.blame(ModelFault::Provider, route.provider.cooling())? {
                continue;
            }
            let price = route.fallback_price;
            let affordable = crate::async_store::run_blocking(budget.worker_job(move |ledger| {
                ledger.refresh_model_budget()?;
                if let Some((input, output)) = price {
                    ledger.check_provider_price(input, output)?;
                }
                Ok(())
            }))
            .await;
            *budget = self.blame(ModelFault::Budget, affordable)?;
            self.current()?;
            if cancelled.is_some_and(|token| token.load(Ordering::SeqCst)) {
                return Err(crate::model::CANCELLED.into());
            }
            self.sent.store(true, Ordering::SeqCst);
            let started = Instant::now();
            let mut text = Preview::default();
            let mut reasoning = Preview::default();
            let mut publish = |delta| -> JResult<()> {
                if self.authority.require_current().is_ok() {
                    on_delta(delta)?;
                }
                Ok(())
            };
            // A refusal of the preview comes back through the same error.
            let mut refused = false;
            let outcome = route
                .model
                .complete_streaming_async(
                    &redacted,
                    tools,
                    &mut |delta| {
                        // Wait for the provider's usage trailer while withholding late output.
                        if self.authority.require_current().is_err() {
                            return Ok(());
                        }
                        let shown = (|| -> JResult<()> {
                            match delta {
                                ModelDelta::Text(chunk) => {
                                    text.push(&chunk);
                                    if let Some(released) = text.release(
                                        |raw| {
                                            self.governance.inspect_model_output(raw, PREVIEW_TEXT)
                                        },
                                        false,
                                    )? {
                                        publish(ModelDelta::Text(released))?;
                                    }
                                }
                                ModelDelta::Reasoning(chunk) => {
                                    reasoning.push(&chunk);
                                    if let Some(released) = reasoning.release(
                                        |raw| {
                                            self.governance
                                                .inspect_model_output(raw, PREVIEW_REASONING)
                                        },
                                        false,
                                    )? {
                                        publish(ModelDelta::Reasoning(released))?;
                                    }
                                }
                            }
                            Ok(())
                        })();
                        refused |= shown.is_err();
                        shown
                    },
                    cancelled,
                )
                .await;
            let _ = route.provider.observe(&outcome, started.elapsed());
            let reply = match outcome {
                Ok(reply) => reply,
                Err(error) if self.managed && error == crate::model::RATE_LIMITED => continue,
                Err(error) => {
                    self.set_fault(if refused {
                        Some(ModelFault::Blocked)
                    } else {
                        classify(&error)
                    });
                    return Err(error);
                }
            };
            let (input, output) = (reply.prompt_tokens, reply.completion_tokens);
            self.prompt_tokens.store(input, Ordering::SeqCst);
            let spent = crate::async_store::run_blocking(
                budget.worker_job(move |ledger| ledger.record_usage(input, output)),
            )
            .await;
            *budget = self.blame(ModelFault::Budget, spent)?;
            self.current()?;
            let released = text.release(
                |raw| self.governance.inspect_model_output(raw, PREVIEW_TEXT),
                true,
            );
            if let Some(released) = self.blame(ModelFault::Blocked, released)? {
                publish(ModelDelta::Text(released))?;
            }
            let released = reasoning.release(
                |raw| self.governance.inspect_model_output(raw, PREVIEW_REASONING),
                true,
            );
            if let Some(released) = self.blame(ModelFault::Blocked, released)? {
                publish(ModelDelta::Reasoning(released))?;
            }
            let message =
                self.blame(ModelFault::Blocked, self.accept(reply.message, reply.stop))?;
            self.current()?;
            return Ok(message);
        }
        self.set_fault(Some(ModelFault::Provider));
        Err("all configured provider routes are rate-limited or cooling down".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(raw: &str) -> JResult<String> {
        Ok(raw.to_string())
    }

    fn governance() -> Governance {
        Governance::new(
            jani_core::policy::DataPolicySpec {
                redact_secrets: true,
                ..Default::default()
            },
            "tenant-a",
            "human-1",
            "SOFTWARE_DEV",
        )
    }

    #[test]
    fn provider_is_derived_from_the_endpoint() {
        assert_eq!(
            provider_from_base("https://api.openai.com/v1"),
            "api.openai.com"
        );
        assert_eq!(
            provider_from_base("http://127.0.0.1:8080/v1"),
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn reasoning_history_is_inspected_before_acceptance() {
        let mut cfg = Config::baseline();
        cfg.api_base = "http://127.0.0.1:1/v1".into();
        cfg.api_key = Some("fixture-key".into());
        let g = governance();
        let gateway = ModelGateway::new(
            &cfg,
            &ModelChoice::from_config(&cfg),
            &g,
            jani_core::authority::AuthorityWindow::default(),
        )
        .unwrap();
        let safe = serde_json::json!({"role":"assistant","content":"","reasoning_content":"first second\n"});
        assert_eq!(gateway.accept(safe.clone(), Stop::Complete).unwrap(), safe);
        let secret = serde_json::json!({"role":"assistant","content":"","reasoning_content":"password=synthetic-test-value"});
        assert!(gateway.accept(secret, Stop::Complete).is_err());
        let incomplete = serde_json::json!({"role":"assistant","content":"","reasoning_content":"-----BEGIN PRIVATE KEY-----\nfixture"});
        assert!(gateway.accept(incomplete, Stop::Complete).is_err());
    }

    #[test]
    fn preview_releases_only_complete_lines() {
        let mut preview = Preview::default();
        preview.push("one");
        assert_eq!(preview.release(plain, false).unwrap(), None);
        preview.push("\ntwo");
        assert_eq!(preview.release(plain, false).unwrap(), Some("one\n".into()));
        assert_eq!(preview.release(plain, true).unwrap(), Some("two".into()));
        assert_eq!(preview.release(plain, true).unwrap(), None);
    }

    #[test]
    fn expired_stream_hides_late_chunks_and_accounts_for_the_usage_trailer() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = Config::baseline();
        cfg.api_base = format!("http://{}/v1", listener.local_addr().unwrap());
        cfg.api_key = Some("fixture-key".into());
        let expires = crate::types::now_unix() + 4;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut size = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        size = value.trim().parse().unwrap();
                    }
                }
            }
            reader.read_exact(&mut vec![0; size]).unwrap();
            let early = "data: {\"choices\":[{\"delta\":{\"content\":\"early line\\nheld fragment\"}}]}\n\n";
            let late = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"late line\\n\",\"reasoning_content\":\"late reasoning\\n\"}}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7}}\n\n",
                "data: [DONE]\n\n",
            );
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{early}", early.len() + late.len()).unwrap();
            while crate::types::now_unix() < expires {
                std::thread::sleep(Duration::from_millis(10));
            }
            stream.write_all(late.as_bytes()).unwrap();
        });
        let dir = std::env::temp_dir().join(crate::types::new_id("jani-expiring-preview"));
        let mut ledger = BudgetLedger::new(&dir, "stream", &Default::default()).unwrap();
        let policy = crate::policy::PolicyEngine::load(&cfg).unwrap();
        let governance = Governance::new(policy.data_policy(), "org", "worker", "SOFTWARE_DEV");
        let gateway = ModelGateway::new(
            &cfg,
            &ModelChoice::from_config(&cfg),
            &governance,
            jani_core::authority::AuthorityWindow::new(Some(expires), None),
        )
        .unwrap();
        let mut previews = Vec::new();
        let error = crate::http::legacy_block_on(gateway.complete_streaming(
            &[],
            &[],
            &mut ledger,
            &mut |delta| {
                previews.push(delta);
                Ok(())
            },
            None,
        ))
        .unwrap_err();
        server.join().unwrap();
        assert!(error.contains("identity assertion has expired"));
        assert!(matches!(previews.as_slice(), [ModelDelta::Text(line)] if line == "early line\n"));
        let used: Value =
            serde_json::from_slice(&std::fs::read(dir.join("budgets/stream.json")).unwrap())
                .unwrap();
        assert_eq!(used["inputTokens"], 11);
        assert_eq!(used["outputTokens"], 7);
        drop(ledger);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn preview_inspects_before_release() {
        let mut preview = Preview::default();
        preview.push("key sk-secret\nnext");
        let redact = |raw: &str| Ok(raw.replace("sk-secret", "[REDACTED]"));
        assert_eq!(
            preview.release(redact, false).unwrap(),
            Some("key [REDACTED]\n".into())
        );
        assert_eq!(preview.release(redact, true).unwrap(), Some("next".into()));
    }

    #[test]
    fn preview_holds_an_unterminated_private_key() {
        let mut preview = Preview::default();
        let begin = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n";
        preview.push(begin);
        assert_eq!(preview.release(plain, false).unwrap(), None);
        assert_eq!(preview.release(plain, true).unwrap(), None);
        preview.push("-----END RSA PRIVATE KEY-----\n");
        let redact = |raw: &str| {
            if raw.contains("-----END ") {
                Ok("[REDACTED:PRIVATE_KEY]\n".to_string())
            } else {
                Ok(raw.to_string())
            }
        };
        let released = preview.release(redact, false).unwrap().unwrap();
        assert!(!released.contains("MIIE"), "{released}");
        assert!(released.contains("REDACTED"), "{released}");
    }

    #[test]
    fn pem_hold_starts_at_the_first_unmatched_private_header() {
        let prefix = concat!(
            "ordinary\n-----BEGIN PRIVATE KEY-----\nfirst\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\npublic\n-----END PUBLIC KEY-----\n"
        );
        let incomplete = format!(
            "{prefix}-----BEGIN RSA PRIVATE KEY-----\nprivate\n\
             -----END EC PRIVATE KEY-----\n\
             -----BEGIN PUBLIC KEY-----\npublic\n-----END PUBLIC KEY-----\n\
             -----BEGIN EC PRIVATE KEY-----\nsecond\n-----END EC PRIVATE KEY-----\n"
        );
        assert_eq!(pem_hold_start(&incomplete), Some(prefix.len()));
        assert_eq!(
            pem_hold_start(&format!("{incomplete}-----END RSA PRIVATE KEY-----\n")),
            None
        );
        assert_eq!(pem_hold_start(prefix), None);
    }

    #[test]
    fn preview_redacts_chunked_json_secret_assignments() {
        let g = governance();
        let inspect = |raw: &str| g.inspect_model_output(raw, PREVIEW_TEXT);
        let input = concat!(
            "before\n",
            r#"{"password":"x", "token":"a b", "apiKey":"say \"hello\" now"}"#,
            "\nafter"
        );
        let expected = "before\n{password=[REDACTED], token=[REDACTED], apiKey=[REDACTED]}\nafter";
        let mut preview = Preview::default();
        let mut emitted = String::new();
        for character in input.chars() {
            preview.push(&character.to_string());
            if let Some(chunk) = preview.release(inspect, false).unwrap() {
                emitted.push_str(&chunk);
            }
            assert!(expected.starts_with(&emitted));
        }
        emitted.push_str(&preview.release(inspect, true).unwrap().unwrap());
        assert_eq!(emitted, expected);
        assert_eq!(inspect(&preview.raw).unwrap(), expected);
        assert_eq!(preview.release(inspect, true).unwrap(), None);
    }

    #[test]
    fn preview_does_not_leak_unfinished_quoted_credentials() {
        let g = governance();
        let inspect = |raw: &str| g.inspect_model_output(raw, PREVIEW_TEXT);
        let mut preview = Preview::default();
        preview.push("before\npassword=\"supersecret\n");
        assert_eq!(
            preview.release(inspect, false).unwrap(),
            Some("before\n".into())
        );
        preview.push("still-private\"\nafter");
        assert_eq!(
            preview.release(inspect, false).unwrap(),
            Some("password=[REDACTED]\n".into())
        );
        assert_eq!(
            preview.release(inspect, true).unwrap(),
            Some("after".into())
        );
        assert_eq!(preview.released, "before\npassword=[REDACTED]\nafter");
        let mut truncated = Preview::default();
        truncated.push(r#"{"password":"supersecret"#);
        assert_eq!(truncated.release(inspect, false).unwrap(), None);
        assert_eq!(
            truncated.release(inspect, true).unwrap(),
            Some("{password=[REDACTED]".into())
        );
        assert!(!truncated.released.contains("supersecret"));
    }

    #[test]
    fn preview_redacts_multiple_private_blocks_among_public_blocks() {
        let g = governance();
        let inspect = |raw: &str| g.inspect_model_output(raw, PREVIEW_TEXT);
        let public = "-----BEGIN PUBLIC KEY-----\npublic\n-----END PUBLIC KEY-----\n";
        let input = format!(
            "before\n{public}-----BEGIN RSA PRIVATE KEY-----\nfirst-private\n\
             -----END RSA PRIVATE KEY-----\n{public}\
             -----BEGIN EC PRIVATE KEY-----\nsecond-private\n-----END EC PRIVATE KEY-----\nafter"
        );
        let expected = format!(
            "before\n{public}[REDACTED:PRIVATE_KEY]\n{public}[REDACTED:PRIVATE_KEY]\nafter"
        );
        let mut preview = Preview::default();
        let mut emitted = String::new();
        for character in input.chars() {
            preview.push(&character.to_string());
            if let Some(chunk) = preview.release(inspect, false).unwrap() {
                emitted.push_str(&chunk);
            }
            assert!(expected.starts_with(&emitted));
            assert!(!emitted.contains("first-private"));
            assert!(!emitted.contains("second-private"));
            assert!(!emitted.contains("PRIVATE KEY-----"));
        }
        emitted.push_str(&preview.release(inspect, true).unwrap().unwrap());
        assert_eq!(emitted, expected);
        assert_eq!(inspect(&preview.raw).unwrap(), expected);
    }

    #[test]
    fn preview_holds_public_and_mismatched_private_blocks_inside_a_private_block() {
        let g = governance();
        let inspect = |raw: &str| g.inspect_model_output(raw, PREVIEW_TEXT);
        let mut preview = Preview::default();
        preview.push("before\n-----BEGIN RSA PRIVATE KEY-----\nouter-private\n");
        assert_eq!(
            preview.release(inspect, false).unwrap(),
            Some("before\n".into())
        );
        for chunk in [
            "-----BEGIN PUBLIC KEY-----\npublic\n-----END PUBLIC KEY-----\n",
            "-----END EC PRIVATE KEY-----\nouter-private-middle\n",
            "-----BEGIN EC PRIVATE KEY-----\ninner-private\n-----END EC PRIVATE KEY-----\n",
            "outer-private-tail\n-----END RSA PRIVATE",
        ] {
            preview.push(chunk);
            assert_eq!(preview.release(inspect, false).unwrap(), None);
            assert_eq!(preview.release(inspect, true).unwrap(), None);
            assert_eq!(preview.released, "before\n");
        }
        preview.push(" KEY-----");
        assert_eq!(preview.release(inspect, false).unwrap(), None);
        assert_eq!(
            preview.release(inspect, true).unwrap(),
            Some("[REDACTED:PRIVATE_KEY]".into())
        );
        assert_eq!(preview.released, "before\n[REDACTED:PRIVATE_KEY]");
        assert_eq!(inspect(&preview.raw).unwrap(), preview.released);
        assert_eq!(preview.release(inspect, true).unwrap(), None);
    }

    #[test]
    fn preview_final_flush_holds_an_incomplete_private_header() {
        let g = governance();
        let inspect = |raw: &str| g.inspect_model_output(raw, PREVIEW_TEXT);
        let mut preview = Preview::default();
        preview.push("before\n-----BEGIN RSA PRIVATE");
        assert_eq!(
            preview.release(inspect, false).unwrap(),
            Some("before\n".into())
        );
        assert_eq!(preview.release(inspect, true).unwrap(), None);
        preview.push(" KEY-----\nprivate-body");
        assert_eq!(preview.release(inspect, false).unwrap(), None);
        assert_eq!(preview.release(inspect, true).unwrap(), None);
        assert_eq!(preview.released, "before\n");
    }

    #[test]
    fn preview_preserves_ordinary_and_public_output_with_governance() {
        let g = governance();
        let inspect = |raw: &str| g.inspect_model_output(raw, PREVIEW_TEXT);
        let input =
            "ordinary café\n-----BEGIN PUBLIC KEY-----\npublic\n-----END PUBLIC KEY-----\ndone";
        let mut preview = Preview::default();
        let mut emitted = String::new();
        for character in input.chars() {
            preview.push(&character.to_string());
            if let Some(chunk) = preview.release(inspect, false).unwrap() {
                emitted.push_str(&chunk);
            }
            assert!(input.starts_with(&emitted));
        }
        emitted.push_str(&preview.release(inspect, true).unwrap().unwrap());
        assert_eq!(emitted, input);
    }

    #[test]
    fn preview_rejects_a_changed_prefix() {
        let mut preview = Preview::default();
        preview.push("safe\n");
        assert_eq!(
            preview.release(plain, false).unwrap(),
            Some("safe\n".into())
        );
        preview.push("more\n");
        for final_flush in [false, true] {
            let error = preview
                .release(|raw| Ok(format!("changed {raw}")), final_flush)
                .unwrap_err();
            assert!(error.contains("changed after release"), "{error}");
        }
    }
    // These fixtures exercise the actual HTTP path, not an injected router mock.
    fn respond_once(
        listener: std::net::TcpListener,
        status: &str,
        content_type: &str,
        body: String,
    ) -> std::thread::JoinHandle<()> {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::time::{Duration, Instant};
        let status = status.to_owned();
        let content_type = content_type.to_owned();
        std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "expected provider request");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                }
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        })
    }

    fn route_fixture(
        primary: &std::net::TcpListener,
        secondary: &std::net::TcpListener,
    ) -> (Config, Vec<Fallback>) {
        let mut cfg = Config::baseline();
        cfg.api_base = format!("http://{}/v1", primary.local_addr().unwrap());
        cfg.api_key = Some("fixture-primary".into());
        cfg.model = "primary-fixture".into();
        let mut secondary_cfg = cfg.clone();
        secondary_cfg.api_base = format!("http://{}/v1", secondary.local_addr().unwrap());
        secondary_cfg.api_key = Some("fixture-secondary".into());
        secondary_cfg.model = "secondary-fixture".into();
        cfg.model_choices
            .push(ModelChoice::from_config(&secondary_cfg));
        let fallback = Fallback {
            profile: "secondary-fixture".into(),
            region: cfg.provider_region.clone(),
            provider_class: cfg.provider_class.clone(),
            usd_per_1k_input: 0.0,
            usd_per_1k_output: 0.0,
        };
        (cfg, vec![fallback])
    }

    #[test]
    fn rate_limit_routes_to_authorized_fallback_and_opens_cooldown() {
        use std::net::TcpListener;
        let primary = TcpListener::bind("127.0.0.1:0").unwrap();
        let secondary = TcpListener::bind("127.0.0.1:0").unwrap();
        let (cfg, routes) = route_fixture(&primary, &secondary);
        let primary_watch = primary.try_clone().unwrap();
        let secondary_again = secondary.try_clone().unwrap();
        let first = respond_once(
            primary,
            "429 Too Many Requests",
            "application/json",
            "{}".into(),
        );
        let body = serde_json::json!({"choices":[{"message":{"role":"assistant","content":"fallback-ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}).to_string();
        let second = respond_once(secondary, "200 OK", "application/json", body.clone());
        let governance = Governance::new(
            jani_core::policy::DataPolicySpec {
                allowed_providers: vec!["*".into()],
                allowed_regions: vec!["*".into()],
                ..Default::default()
            },
            "tenant-a",
            "human-1",
            "SOFTWARE_DEV",
        );
        let gateway = ModelGateway::with_fallbacks(
            &cfg,
            &ModelChoice::from_config(&cfg),
            &governance,
            Default::default(),
            routes,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(crate::types::new_id("jani-fallback"));
        let mut budget = BudgetLedger::new(&dir, "route", &Default::default()).unwrap();
        let reply =
            crate::http::legacy_block_on(gateway.complete(&[], &[], &mut budget, None)).unwrap();
        assert_eq!(reply["content"], "fallback-ok");
        first.join().unwrap();
        second.join().unwrap();
        assert!(gateway.routes[0].provider.cooling().unwrap());
        assert_eq!(
            gateway.routes[0].provider.snapshot().unwrap()["rateLimits"],
            1
        );
        // The next call skips the cooling primary without issuing another HTTP request.
        let third = respond_once(secondary_again, "200 OK", "application/json", body);
        let reply =
            crate::http::legacy_block_on(gateway.complete(&[], &[], &mut budget, None)).unwrap();
        assert_eq!(reply["content"], "fallback-ok");
        third.join().unwrap();
        primary_watch.set_nonblocking(true).unwrap();
        assert!(
            matches!(primary_watch.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
        let used: Value =
            serde_json::from_slice(&std::fs::read(dir.join("budgets/route.json")).unwrap())
                .unwrap();
        assert_eq!(used["inputTokens"], 6);
        assert_eq!(used["outputTokens"], 4);
        drop(budget);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_requires_its_own_egress_authorization() {
        use std::net::TcpListener;
        let primary = TcpListener::bind("127.0.0.1:0").unwrap();
        let secondary = TcpListener::bind("127.0.0.1:0").unwrap();
        let (cfg, routes) = route_fixture(&primary, &secondary);
        let first = respond_once(
            primary,
            "429 Too Many Requests",
            "application/json",
            "{}".into(),
        );
        let policy = jani_core::policy::DataPolicySpec {
            allowed_providers: vec![provider_from_base(&cfg.api_base)],
            allowed_regions: vec![cfg.provider_region.clone()],
            ..Default::default()
        };
        let governance = Governance::new(policy, "tenant-a", "human-1", "SOFTWARE_DEV");
        let gateway = ModelGateway::with_fallbacks(
            &cfg,
            &ModelChoice::from_config(&cfg),
            &governance,
            Default::default(),
            routes,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(crate::types::new_id("jani-denied-fallback"));
        let mut budget = BudgetLedger::new(&dir, "route", &Default::default()).unwrap();
        let error = crate::http::legacy_block_on(gateway.complete(&[], &[], &mut budget, None))
            .unwrap_err();
        first.join().unwrap();
        assert!(error.contains("not an approved sink"), "{error}");
        secondary.set_nonblocking(true).unwrap();
        assert!(matches!(secondary.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        drop(budget);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_price_cannot_exceed_accounting_rates() {
        use std::net::TcpListener;
        let primary = TcpListener::bind("127.0.0.1:0").unwrap();
        let secondary = TcpListener::bind("127.0.0.1:0").unwrap();
        let (cfg, mut routes) = route_fixture(&primary, &secondary);
        routes[0].usd_per_1k_input = 1.0;
        let first = respond_once(
            primary,
            "429 Too Many Requests",
            "application/json",
            "{}".into(),
        );
        let policy = jani_core::policy::DataPolicySpec {
            allowed_providers: vec!["*".into()],
            allowed_regions: vec![cfg.provider_region.clone()],
            ..Default::default()
        };
        let governance = Governance::new(policy, "tenant-a", "human-1", "SOFTWARE_DEV");
        let gateway = ModelGateway::with_fallbacks(
            &cfg,
            &ModelChoice::from_config(&cfg),
            &governance,
            Default::default(),
            routes,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(crate::types::new_id("jani-price-fallback"));
        let mut budget = BudgetLedger::new(&dir, "route", &Default::default()).unwrap();
        let error = crate::http::legacy_block_on(gateway.complete(&[], &[], &mut budget, None))
            .unwrap_err();
        first.join().unwrap();
        assert!(error.contains("fallback price exceeds"), "{error}");
        secondary.set_nonblocking(true).unwrap();
        assert!(matches!(secondary.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        drop(budget);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ambiguous_server_failure_never_routes_to_another_provider() {
        use std::net::TcpListener;
        let primary = TcpListener::bind("127.0.0.1:0").unwrap();
        let secondary = TcpListener::bind("127.0.0.1:0").unwrap();
        let (cfg, routes) = route_fixture(&primary, &secondary);
        let first = respond_once(
            primary,
            "503 Service Unavailable",
            "application/json",
            "{}".into(),
        );
        let governance = Governance::new(
            jani_core::policy::DataPolicySpec {
                allowed_providers: vec!["*".into()],
                allowed_regions: vec!["*".into()],
                ..Default::default()
            },
            "tenant-a",
            "human-1",
            "SOFTWARE_DEV",
        );
        let gateway = ModelGateway::with_fallbacks(
            &cfg,
            &ModelChoice::from_config(&cfg),
            &governance,
            Default::default(),
            routes,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(crate::types::new_id("jani-ambiguous-fallback"));
        let mut budget = BudgetLedger::new(&dir, "route", &Default::default()).unwrap();
        let error = crate::http::legacy_block_on(gateway.complete(&[], &[], &mut budget, None))
            .unwrap_err();
        first.join().unwrap();
        assert!(error.contains("HTTP 503"), "{error}");
        secondary.set_nonblocking(true).unwrap();
        assert!(matches!(secondary.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        drop(budget);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn streaming_rate_limit_falls_back_without_duplicate_preview() {
        use std::net::TcpListener;
        let primary = TcpListener::bind("127.0.0.1:0").unwrap();
        let secondary = TcpListener::bind("127.0.0.1:0").unwrap();
        let (cfg, routes) = route_fixture(&primary, &secondary);
        let first = respond_once(
            primary,
            "429 Too Many Requests",
            "application/json",
            "{}".into(),
        );
        let event = serde_json::json!({"choices":[{"delta":{"content":"fallback stream\n"}}]});
        let usage =
            serde_json::json!({"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}});
        let body = format!("data: {event}\n\ndata: {usage}\n\ndata: [DONE]\n\n");
        let second = respond_once(secondary, "200 OK", "text/event-stream", body);
        let governance = Governance::new(
            jani_core::policy::DataPolicySpec {
                allowed_providers: vec!["*".into()],
                allowed_regions: vec!["*".into()],
                ..Default::default()
            },
            "tenant-a",
            "human-1",
            "SOFTWARE_DEV",
        );
        let gateway = ModelGateway::with_fallbacks(
            &cfg,
            &ModelChoice::from_config(&cfg),
            &governance,
            Default::default(),
            routes,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(crate::types::new_id("jani-stream-fallback"));
        let mut budget = BudgetLedger::new(&dir, "route", &Default::default()).unwrap();
        let mut text = String::new();
        let reply = crate::http::legacy_block_on(gateway.complete_streaming(
            &[],
            &[],
            &mut budget,
            &mut |delta| {
                if let ModelDelta::Text(chunk) = delta {
                    text.push_str(&chunk);
                }
                Ok(())
            },
            None,
        ))
        .unwrap();
        first.join().unwrap();
        second.join().unwrap();
        assert_eq!(reply["content"], "fallback stream\n");
        assert_eq!(text, "fallback stream\n");
        drop(budget);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

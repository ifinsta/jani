//! What one step of work found, in a shape a person can explore.
//!
//! The browser workspace draws each step of a turn as a point in a graph and lets
//! the person open it: the definitions in a file that was read, where a search
//! matched, whether a check passed. This module derives that from the request and
//! its result. It adds no new access: it only summarises what the broker already
//! returned to this session.
//!
//! Every string that comes from a file, a command or the model goes through
//! output inspection **as a whole, before it is cut**, so a secret cannot slip
//! past by being split across a boundary. If inspection refuses, the content is
//! left out and only the fact of the step remains.

use crate::types::Classification;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

const MAX_ITEMS: usize = 8;
const PEEK_LINES: usize = 24;
const PEEK_BYTES: usize = 1600;
const LABEL_CHARS: usize = 80;

/// Returns the text if it may be shown, redacted as policy requires.
pub type Inspect<'a> = dyn Fn(&str) -> Option<String> + 'a;

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn peek(lines: impl Iterator<Item = impl AsRef<str>>) -> String {
    let mut out = String::new();
    for line in lines.take(PEEK_LINES) {
        let line = clip(line.as_ref(), 160);
        if out.len() + line.len() + 1 > PEEK_BYTES {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    out
}

fn item(label: &str, note: impl Into<String>) -> Value {
    json!({"label": clip(label.trim(), LABEL_CHARS), "note": note.into()})
}

fn set_items(out: &mut Map<String, Value>, mut items: Vec<Value>) {
    let more = items.len().saturating_sub(MAX_ITEMS);
    items.truncate(MAX_ITEMS);
    if more > 0 {
        out.insert("more".into(), json!(more));
    }
    out.insert("items".into(), Value::Array(items));
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A named thing defined on this line, in the languages we meet most.
fn definition(line: &str) -> Option<String> {
    let mut rest = line.trim_start();
    for prefix in [
        "pub(crate) ",
        "pub ",
        "export default ",
        "export ",
        "async ",
        "unsafe ",
        "static ",
    ] {
        rest = rest.strip_prefix(prefix).unwrap_or(rest);
    }
    let kinds = [
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "mod ",
        "class ",
        "def ",
        "function ",
        "interface ",
        "func ",
    ];
    for kind in kinds {
        if let Some(after) = rest.strip_prefix(kind) {
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(format!("{} {name}", kind.trim_end()));
            }
        }
    }
    None
}

fn heading(line: &str) -> Option<String> {
    let hashes = line.chars().take_while(|c| *c == '#').count();
    if !(1..=3).contains(&hashes) {
        return None;
    }
    let text = line[hashes..].strip_prefix(' ')?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn document(out: &mut Map<String, Value>, path: &str, body: &str) {
    let lines = body.lines().count();
    out.insert("lines".into(), json!(lines));
    let prose = path.ends_with(".md") || path.ends_with(".mdx");
    let mut found = Vec::new();
    let mut fenced = false;
    for (index, line) in body.lines().enumerate() {
        if prose && line.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        let name = if prose {
            (!fenced).then(|| heading(line)).flatten()
        } else {
            definition(line)
        };
        if let Some(name) = name {
            found.push(item(&name, format!("line {}", index + 1)));
        }
    }
    out.insert(
        "found".into(),
        json!(if prose { "sections" } else { "definitions" }),
    );
    out.insert("count".into(), json!(found.len()));
    set_items(out, found);
    out.insert("peek".into(), json!(peek(body.lines())));
}

fn survey(out: &mut Map<String, Value>, directory: &str, listing: &str) {
    let base = match directory.trim_end_matches('/') {
        "" | "." => String::new(),
        dir => format!("{dir}/"),
    };
    let mut files = 0usize;
    let mut folders = 0usize;
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut top: BTreeMap<String, (bool, usize)> = BTreeMap::new();
    for entry in listing.lines().filter(|l| !l.is_empty()) {
        let is_dir = entry.ends_with('/');
        if is_dir {
            folders += 1;
        } else {
            files += 1;
            let name = entry.rsplit('/').next().unwrap_or(entry);
            if let Some((stem, ext)) = name.rsplit_once('.') {
                if !stem.is_empty() {
                    *kinds.entry(format!(".{ext}")).or_default() += 1;
                }
            }
        }
        let relative = entry.strip_prefix(&base).unwrap_or(entry);
        match relative.split_once('/') {
            Some((first, rest)) => {
                let slot = top.entry(first.to_string()).or_insert((true, 0));
                slot.0 = true;
                if !rest.is_empty() && !rest.ends_with('/') {
                    slot.1 += 1;
                }
            }
            None => {
                top.entry(relative.to_string()).or_insert((false, 0));
            }
        }
    }
    out.insert("count".into(), json!(files));
    out.insert("folders".into(), json!(folders));
    let mut kinds: Vec<(String, usize)> = kinds.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.insert(
        "mostly".into(),
        json!(kinds.into_iter().take(2).map(|k| k.0).collect::<Vec<_>>()),
    );
    let mut entries: Vec<(String, (bool, usize))> = top.into_iter().collect();
    entries.sort_by(|a, b| (b.1 .0, b.1 .1).cmp(&(a.1 .0, a.1 .1)).then(a.0.cmp(&b.0)));
    let items = entries
        .into_iter()
        .map(|(name, (is_dir, inside))| {
            if is_dir {
                item(&format!("{name}/"), plural(inside, "file", "files"))
            } else {
                item(&name, "file")
            }
        })
        .collect();
    set_items(out, items);
    out.insert("peek".into(), json!(peek(listing.lines())));
}

fn search_pattern(argv: &[&str]) -> Option<String> {
    let program = argv.first()?.rsplit(['/', '\\']).next()?;
    let skip = match program {
        "rg" | "grep" => 1,
        "git" if argv.get(1) == Some(&"grep") => 2,
        _ => return None,
    };
    argv.iter()
        .skip(skip)
        .find(|a| !a.starts_with('-'))
        .map(|a| a.to_string())
}

fn matches(out: &mut Map<String, Value>, stdout: &str) {
    let mut by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total = 0usize;
    for line in stdout.lines() {
        let Some((file, rest)) = line.split_once(':') else {
            continue;
        };
        total += 1;
        let at = rest.split_once(':').map_or("", |(n, _)| n);
        by_file
            .entry(file.to_string())
            .or_default()
            .push(at.to_string());
    }
    out.insert("count".into(), json!(total));
    out.insert("files".into(), json!(by_file.len()));
    let mut files: Vec<(String, Vec<String>)> = by_file.into_iter().collect();
    files.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    let items = files
        .into_iter()
        .map(|(file, at)| item(&file, plural(at.len(), "match", "matches")))
        .collect();
    set_items(out, items);
}

fn command(out: &mut Map<String, Value>, argv: &[&str], data: &Value, inspect: &Inspect) {
    let stdout = data["stdout"]
        .as_str()
        .and_then(inspect)
        .unwrap_or_default();
    let stderr = data["stderr"]
        .as_str()
        .and_then(inspect)
        .unwrap_or_default();
    let passed = data["command_succeeded"].as_bool().unwrap_or(false);
    out.insert("passed".into(), json!(passed));
    if let Some(code) = data["exit_code"].as_i64() {
        out.insert("exit".into(), json!(code));
    }
    if let Some(pattern) = search_pattern(argv).and_then(|p| inspect(&p)) {
        out.insert("kind".into(), json!("search"));
        out.insert("pattern".into(), json!(clip(&pattern, LABEL_CHARS)));
        matches(out, &stdout);
    } else {
        let notable = stdout
            .lines()
            .chain(stderr.lines())
            .map(str::trim)
            .filter(|line| {
                let low = line.to_ascii_lowercase();
                [
                    "test result",
                    "error",
                    "warning:",
                    "failed",
                    "panicked",
                    "passed",
                ]
                .iter()
                .any(|mark| low.contains(mark))
            })
            .map(|line| item(line, ""))
            .collect();
        set_items(out, notable);
    }
    let all: Vec<&str> = stdout.lines().chain(stderr.lines()).collect();
    let tail = all.len().saturating_sub(PEEK_LINES);
    out.insert("peek".into(), json!(peek(all[tail..].iter())));
}

/// The agent's task list, in full: it is already bounded, and a list with steps
/// missing would misstate the plan. A title that may not be shown keeps its
/// place and state.
fn task_list(out: &mut Map<String, Value>, params: &Value, inspect: &Inspect) {
    let Ok(steps) = crate::checklist::parse(params) else {
        return;
    };
    let items = steps
        .iter()
        .map(|step| {
            let title = inspect(step.title).unwrap_or_else(|| "A step that cannot be shown".into());
            json!({"label": clip(&title, crate::checklist::MAX_TITLE_CHARS), "note": step.state})
        })
        .collect();
    out.insert(
        "count".into(),
        json!(steps.iter().filter(|s| s.state != "dropped").count()),
    );
    out.insert(
        "finished".into(),
        json!(steps.iter().filter(|s| s.state == "done").count()),
    );
    out.insert("items".into(), Value::Array(items));
}

/// Summarise one finished step. `response` is the serialized tool result.
pub fn of(tool: &str, params: Option<&Value>, response: &Value, inspect: &Inspect) -> Value {
    let empty = json!({});
    let params = params.unwrap_or(&empty);
    let field = |key: &str| params.get(key).and_then(Value::as_str).unwrap_or("");
    let argv: Vec<&str> = params
        .get("argv")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let (kind, target) = match tool {
        "read" => ("read", field("path").to_string()),
        "list" => (
            "list",
            match field("directory") {
                "" => ".".to_string(),
                dir => dir.to_string(),
            },
        ),
        "write" => ("write", field("path").to_string()),
        "edit" => ("write", field("path").to_string()),
        "search" => ("search", field("pattern").to_string()),
        "command" => ("command", argv.join(" ")),
        "skill_read" => ("skill", field("name").to_string()),
        "remember" => ("note", field("topic").to_string()),
        "ask" => ("question", field("question").to_string()),
        "checklist" => ("plan", String::new()),
        "native_tool" => (
            "native",
            format!("{} {}", field("tool"), field("operation"))
                .trim()
                .to_string(),
        ),
        "plugin" => (
            "connector",
            format!("{} {}", field("plugin_id"), field("capability"))
                .trim()
                .to_string(),
        ),
        other => ("connector", other.to_string()),
    };
    let mut out = Map::new();
    out.insert("kind".into(), json!(kind));
    let target = inspect(&target).unwrap_or_default();
    out.insert("target".into(), json!(clip(&target, 200)));
    let status = response["status"].as_str().unwrap_or("");
    out.insert("status".into(), json!(status));
    if let Some(error) = response["error"].as_str().and_then(inspect) {
        out.insert("error".into(), json!(clip(&error, 240)));
    }
    if status != crate::types::tool_status::OK {
        return Value::Object(out);
    }
    // Content the policy marks as restricted is never echoed to a screen.
    if response["classification"]
        .as_str()
        .and_then(Classification::parse)
        .is_some_and(|c| c >= Classification::Restricted)
    {
        out.insert("withheld".into(), json!(true));
        return Value::Object(out);
    }
    let data = &response["data"];
    match kind {
        "read" => {
            if let Some(body) = data["contents"].as_str().and_then(inspect) {
                document(&mut out, &target, &body);
            }
        }
        "skill" => {
            if let Some(body) = data["contents"].as_str().and_then(inspect) {
                document(&mut out, "skill.md", &body);
            }
        }
        "list" => {
            if let Some(listing) = data["files"].as_str().and_then(inspect) {
                survey(&mut out, &target, &listing);
            }
        }
        "write" => {
            let written = if tool == "edit" {
                field("new_text")
            } else {
                field("content")
            };
            if let Some(body) = inspect(written) {
                out.insert("lines".into(), json!(body.lines().count()));
                out.insert("peek".into(), json!(peek(body.lines())));
            }
        }
        "command" => command(&mut out, &argv, data, inspect),
        "plan" => task_list(&mut out, params, inspect),
        "note" => {
            if let Some(note) = inspect(field("note")) {
                out.insert("peek".into(), json!(peek(note.lines())));
            }
        }
        "question" => {
            if let Some(answer) = data["answer"].as_str().and_then(inspect) {
                out.insert("peek".into(), json!(peek(answer.lines())));
            }
        }
        // Built-in and outside services return shapes of their own. Name what
        // came back without echoing values.
        _ => {
            if let Some(object) = data.as_object() {
                let items = object
                    .iter()
                    .map(|(key, value)| {
                        let note = match value {
                            Value::Array(a) => plural(a.len(), "entry", "entries"),
                            Value::Object(o) => plural(o.len(), "field", "fields"),
                            _ => String::new(),
                        };
                        item(&inspect(key).unwrap_or_default(), note)
                    })
                    .collect();
                set_items(&mut out, items);
            }
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(text: &str) -> Option<String> {
        Some(text.replace("hunter2", "[redacted]"))
    }

    fn ok(data: Value) -> Value {
        json!({"status": "ok", "classification": "INTERNAL", "data": data})
    }

    #[test]
    fn a_read_names_what_the_file_defines() {
        let out = of(
            "read",
            Some(&json!({"path": "src/auth.rs"})),
            &ok(json!({"contents": "use x;\npub fn verify(a: &str) {}\nstruct Token;\n"})),
            &show,
        );
        assert_eq!(out["kind"], "read");
        assert_eq!(out["lines"], 3);
        assert_eq!(out["items"][0]["label"], "fn verify");
        assert_eq!(out["items"][0]["note"], "line 2");
        assert_eq!(out["items"][1]["label"], "struct Token");
    }

    #[test]
    fn markdown_headings_inside_a_fence_are_not_sections() {
        let out = of(
            "read",
            Some(&json!({"path": "README.md"})),
            &ok(json!({"contents": "# Title\n```sh\n# comment\n```\n## Use\n"})),
            &show,
        );
        assert_eq!(out["count"], 2);
        assert_eq!(out["found"], "sections");
    }

    #[test]
    fn a_list_counts_files_and_groups_folders() {
        let out = of(
            "list",
            Some(&json!({"directory": "."})),
            &ok(json!({"files": "README.md\nsrc/\nsrc/a.rs\nsrc/b.rs"})),
            &show,
        );
        assert_eq!(out["count"], 3);
        assert_eq!(out["folders"], 1);
        assert_eq!(out["mostly"][0], ".rs");
        assert_eq!(out["items"][0]["label"], "src/");
        assert_eq!(out["items"][0]["note"], "2 files");
    }

    #[test]
    fn a_search_groups_matches_by_file() {
        let out = of(
            "command",
            Some(&json!({"argv": ["rg", "-n", "verify"]})),
            &ok(
                json!({"stdout": "a.rs:1:verify\na.rs:9:verify\nb.rs:2:verify\n",
                       "stderr": "", "exit_code": 0, "command_succeeded": true}),
            ),
            &show,
        );
        assert_eq!(out["kind"], "search");
        assert_eq!(out["pattern"], "verify");
        assert_eq!(out["count"], 3);
        assert_eq!(out["files"], 2);
        assert_eq!(out["items"][0]["label"], "a.rs");
    }

    #[test]
    fn content_is_inspected_before_it_is_shown() {
        let out = of(
            "read",
            Some(&json!({"path": "a.env.example"})),
            &ok(json!({"contents": "password=hunter2\n"})),
            &show,
        );
        assert!(!out.to_string().contains("hunter2"));
        let refused = of(
            "read",
            Some(&json!({"path": "a"})),
            &ok(json!({"contents": "x"})),
            &|_| None,
        );
        assert!(refused.get("peek").is_none());
    }

    #[test]
    fn a_task_list_is_shown_whole_and_inspected() {
        let steps: Vec<Value> = (0..10)
            .map(|i| json!({"title": format!("step {i}"), "state": if i < 4 { "done" } else { "pending" }}))
            .chain([json!({"title": "use hunter2", "state": "dropped"})])
            .collect();
        let params = json!({ "steps": steps });
        let out = of("checklist", Some(&params), &ok(json!({})), &show);
        assert_eq!(out["kind"], "plan");
        assert_eq!(out["count"], 10);
        assert_eq!(out["finished"], 4);
        assert_eq!(out["items"].as_array().unwrap().len(), 11);
        assert_eq!(out["items"][10]["label"], "use [redacted]");
        assert!(!out.to_string().contains("hunter2"));
        let refused = of("checklist", Some(&params), &ok(json!({})), &|_| None);
        assert_eq!(refused["items"][0]["label"], "A step that cannot be shown");
        assert_eq!(refused["items"][0]["note"], "done");
    }

    #[test]
    fn restricted_and_refused_results_carry_no_content() {
        let restricted = of(
            "read",
            Some(&json!({"path": "a"})),
            &json!({"status": "ok", "classification": "RESTRICTED", "data": {"contents": "top"}}),
            &show,
        );
        assert_eq!(restricted["withheld"], true);
        assert!(restricted.get("peek").is_none());
        let denied = of(
            "write",
            Some(&json!({"path": "a", "content": "body"})),
            &json!({"status": "denied", "error": "outside the allowed folder"}),
            &show,
        );
        assert_eq!(denied["error"], "outside the allowed folder");
        assert!(denied.get("peek").is_none());
    }
}

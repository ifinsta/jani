//! Making room inside one turn.
//!
//! Dropping whole earlier requests does nothing for a single long task, which
//! is where the conversation grows fastest. Here the bulk goes first: the
//! output of older tool calls, and the file text older calls sent. What was
//! asked, what the model said and decided, which calls it made and any refusal
//! it got all stay.

use serde_json::{json, Map, Value};

/// Newest tool results left untouched while there is any other way to make room.
const KEEP_RECENT: usize = 6;
/// Results and arguments smaller than this are not worth clearing.
const WORTH_CLEARING: usize = 600;
/// String arguments that carry file text.
const BULKY_ARGUMENTS: [&str; 4] = ["content", "old_text", "new_text", "arguments"];

/// A tool call whose text left the model's context.
#[derive(Debug, PartialEq, Eq)]
pub struct Cleared {
    pub tool: String,
    /// The `path` argument, for the file tools.
    pub path: Option<String>,
}

pub fn size(message: &Value) -> usize {
    serde_json::to_string(message)
        .map(|text| text.len())
        .unwrap_or(0)
        + crate::images::count(message) * crate::images::WEIGHT
}

pub fn total(messages: &[Value]) -> usize {
    messages.iter().map(size).sum()
}

/// The tool name and path behind the result at `index`.
fn origin(messages: &[Value], index: usize) -> Cleared {
    let id = &messages[index]["tool_call_id"];
    let call = messages[..index].iter().rev().find_map(|message| {
        message["tool_calls"]
            .as_array()?
            .iter()
            .find(|call| &call["id"] == id)
    });
    let tool = call
        .and_then(|call| call["function"]["name"].as_str())
        .unwrap_or("tool")
        .to_string();
    let path = call
        .and_then(|call| call["function"]["arguments"].as_str())
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|args| args["path"].as_str().map(str::to_string));
    Cleared { tool, path }
}

fn stub(content: &str) -> String {
    let parsed: Value = serde_json::from_str(content).unwrap_or(Value::Null);
    let mut out = Map::new();
    if let Some(status) = parsed["status"].as_str() {
        out.insert("status".into(), json!(status));
    }
    if let Some(error) = parsed["error"].as_str() {
        out.insert(
            "error".into(),
            json!(error.chars().take(300).collect::<String>()),
        );
    }
    out.insert("cleared".into(), json!(true));
    out.insert(
        "note".into(),
        json!("This earlier result was cleared to make room in the conversation. Call the tool again if you need it."),
    );
    Value::Object(out).to_string()
}

/// Replace long file text in a call's arguments. The result is still valid JSON.
fn shorten_arguments(call: &mut Value) -> bool {
    let Some(raw) = call["function"]["arguments"].as_str() else {
        return false;
    };
    if raw.len() < WORTH_CLEARING {
        return false;
    }
    let Ok(Value::Object(mut args)) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    let mut changed = false;
    for key in BULKY_ARGUMENTS {
        let Some(value) = args.get_mut(key) else {
            continue;
        };
        let length = value.as_str().map_or(0, str::len);
        if length >= WORTH_CLEARING {
            *value = json!(format!("[cleared to make room: {length} bytes were sent]"));
            changed = true;
        }
    }
    if changed {
        call["function"]["arguments"] = json!(Value::Object(args).to_string());
    }
    changed
}

/// Clear older tool output, oldest first, until the conversation is no larger
/// than `target`. The newest `keep` results are left alone.
fn clear_older(messages: &mut [Value], target: usize, keep: usize) -> Vec<Cleared> {
    let mut bytes = total(messages);
    let results: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter(|(_, message)| message["role"] == "tool")
        .map(|(index, _)| index)
        .collect();
    let older = results.len().saturating_sub(keep);
    let boundary = results.get(older).copied().unwrap_or(messages.len());
    let mut cleared = Vec::new();
    for index in 0..boundary {
        if bytes <= target {
            break;
        }
        let before = size(&messages[index]);
        if messages[index]["role"] == "tool" {
            let content = messages[index]["content"].as_str().unwrap_or("");
            if content.len() < WORTH_CLEARING {
                continue;
            }
            let replacement = stub(content);
            let source = origin(messages, index);
            messages[index]["content"] = json!(replacement);
            cleared.push(source);
        } else if let Some(calls) = messages[index]["tool_calls"].as_array_mut() {
            for call in calls {
                if shorten_arguments(call) {
                    let args = call["function"]["arguments"].as_str().unwrap_or("{}");
                    cleared.push(Cleared {
                        tool: call["function"]["name"]
                            .as_str()
                            .unwrap_or("tool")
                            .to_string(),
                        path: serde_json::from_str::<Value>(args)
                            .ok()
                            .and_then(|args| args["path"].as_str().map(str::to_string)),
                    });
                }
            }
        }
        bytes = bytes + size(&messages[index]) - before;
    }
    cleared
}

/// First pass, when over `limit`: clear old output down to well under it, so the
/// next few steps do not each rewrite history (and lose the provider's cache).
pub fn clear_old_output(messages: &mut [Value], limit: usize) -> Vec<Cleared> {
    if total(messages) <= limit {
        return Vec::new();
    }
    clear_older(messages, limit / 10 * 7, KEEP_RECENT)
}

/// Last resort: keep only the newest result.
pub fn clear_all_but_newest(messages: &mut [Value], limit: usize) -> Vec<Cleared> {
    if total(messages) <= limit {
        return Vec::new();
    }
    clear_older(messages, limit, 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conversation(reads: usize) -> Vec<Value> {
        let mut messages = vec![
            json!({"role": "system", "content": "rules"}),
            json!({"role": "user", "content": "fix the bug"}),
        ];
        for i in 0..reads {
            messages.push(json!({"role": "assistant", "content": format!("decision {i}"), "tool_calls": [
                {"id": format!("c{i}"), "type": "function", "function": {"name": "read", "arguments": format!("{{\"path\":\"f{i}\"}}")}}
            ]}));
            messages.push(json!({"role": "tool", "tool_call_id": format!("c{i}"),
                "content": json!({"status": "ok", "data": {"contents": "x".repeat(10_000)}}).to_string()}));
        }
        messages
    }

    #[test]
    fn old_output_is_cleared_and_the_task_and_decisions_stay() {
        let mut messages = conversation(30);
        let count = messages.len();
        let cleared = clear_old_output(&mut messages, 150_000);
        assert!(total(&messages) <= 150_000);
        assert_eq!(messages.len(), count);
        assert_eq!(messages[1]["content"], "fix the bug");
        assert_eq!(messages[2]["content"], "decision 0");
        assert_eq!(
            cleared[0],
            Cleared {
                tool: "read".into(),
                path: Some("f0".into())
            }
        );
        let newest = messages.last().unwrap()["content"].as_str().unwrap();
        assert!(newest.len() > 10_000);
        assert!(messages[3]["content"].as_str().unwrap().contains("cleared"));
    }

    #[test]
    fn nothing_changes_inside_the_limit() {
        let mut messages = conversation(3);
        let before = messages.clone();
        assert!(clear_old_output(&mut messages, 1_000_000).is_empty());
        assert_eq!(messages, before);
    }

    #[test]
    fn sent_file_text_is_shortened_but_arguments_stay_json() {
        let mut messages = conversation(8);
        messages.insert(
            2,
            json!({"role": "assistant", "content": "", "tool_calls": [{"id": "w", "type": "function",
                "function": {"name": "write", "arguments": json!({"path": "big", "content": "y".repeat(50_000)}).to_string()}}]}),
        );
        messages.insert(
            3,
            json!({"role": "tool", "tool_call_id": "w", "content": "{\"status\":\"ok\"}"}),
        );
        let cleared = clear_old_output(&mut messages, 80_000);
        assert!(cleared.iter().any(|c| c.path.as_deref() == Some("big")));
        let args: Value = serde_json::from_str(
            messages[2]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(args["path"], "big");
        assert!(args["content"].as_str().unwrap().contains("50000 bytes"));
    }

    #[test]
    fn the_last_resort_keeps_the_newest_result() {
        let mut messages = conversation(4);
        clear_all_but_newest(&mut messages, 12_000);
        assert!(total(&messages) <= 14_000);
        assert!(messages.last().unwrap()["content"].as_str().unwrap().len() > 10_000);
    }

    #[test]
    fn refusals_survive_clearing() {
        let text =
            json!({"status": "denied", "error": "outside write scope", "pad": "z".repeat(900)});
        let short = stub(&text.to_string());
        assert!(short.contains("outside write scope"));
        assert!(short.len() < WORTH_CLEARING);
    }
}

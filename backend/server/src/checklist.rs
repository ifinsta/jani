//! The task list the agent shows the operator: what it means to do, and how far
//! it says it has got.
//!
//! The list is the agent's own account. It changes nothing in the project, grants
//! nothing, and is never counted as evidence that work was done; what actually
//! happened is the journal's to say. Each call carries the whole list, so there is
//! no hidden state to drift from what the operator sees.

use serde_json::Value;

pub const MAX_STEPS: usize = 12;
pub const MAX_TITLE_CHARS: usize = 120;
pub const STATES: [&str; 4] = ["pending", "active", "done", "dropped"];

#[derive(Debug, PartialEq, Eq)]
pub struct Step<'a> {
    pub title: &'a str,
    pub state: &'a str,
}

/// Read a list from tool arguments, refusing anything the operator could not be
/// shown as written.
pub fn parse(args: &Value) -> Result<Vec<Step<'_>>, String> {
    let items = args
        .get("steps")
        .and_then(Value::as_array)
        .ok_or("steps must be a list")?;
    if items.is_empty() || items.len() > MAX_STEPS {
        return Err(format!("a task list has 1..={MAX_STEPS} steps"));
    }
    let steps = items
        .iter()
        .map(|item| {
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if title.is_empty()
                || title.chars().count() > MAX_TITLE_CHARS
                || title.chars().any(char::is_control)
            {
                return Err(format!(
                    "each step needs a one-line title of 1..={MAX_TITLE_CHARS} characters"
                ));
            }
            let state = item
                .get("state")
                .and_then(Value::as_str)
                .filter(|state| STATES.contains(state))
                .ok_or_else(|| format!("each step state is one of {}", STATES.join(", ")))?;
            Ok(Step { title, state })
        })
        .collect::<Result<Vec<_>, String>>()?;
    if steps.iter().filter(|step| step.state == "active").count() > 1 {
        return Err("only one step can be active at a time".into());
    }
    Ok(steps)
}

/// One line for a terminal or an activity feed: what is being worked on now, or
/// how much of the list is done.
pub fn summary(steps: &[Step<'_>]) -> String {
    let total = steps.iter().filter(|step| step.state != "dropped").count();
    let done = steps.iter().filter(|step| step.state == "done").count();
    match steps.iter().find(|step| step.state == "active") {
        Some(step) => format!("task list ({done} of {total} done): {}", step.title),
        None => format!("task list ({done} of {total} done)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn list(steps: Value) -> Value {
        json!({ "steps": steps })
    }

    #[test]
    fn a_list_reads_back_and_summarises_the_active_step() {
        let args = list(json!([
            {"title": " Read the sign-in code ", "state": "done"},
            {"title": "Fix the expiry check", "state": "active"},
            {"title": "Rewrite the docs", "state": "dropped"},
            {"title": "Run the tests", "state": "pending"},
        ]));
        let steps = parse(&args).unwrap();
        assert_eq!(steps[0].title, "Read the sign-in code");
        assert_eq!(
            summary(&steps),
            "task list (1 of 3 done): Fix the expiry check"
        );
    }

    #[test]
    fn unreadable_lists_are_refused() {
        let long = "x".repeat(MAX_TITLE_CHARS + 1);
        let many: Vec<Value> = (0..=MAX_STEPS)
            .map(|i| json!({"title": format!("step {i}"), "state": "pending"}))
            .collect();
        for steps in [
            json!([]),
            json!(many),
            json!([{"title": "  ", "state": "pending"}]),
            json!([{"title": long, "state": "pending"}]),
            json!([{"title": "two\nlines", "state": "pending"}]),
            json!([{"title": "a", "state": "finished"}]),
            json!([{"title": "a", "state": "active"}, {"title": "b", "state": "active"}]),
        ] {
            assert!(parse(&list(steps.clone())).is_err(), "{steps}");
        }
    }
}

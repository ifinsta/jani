//! What a plugin's commands and panels look like on screen.
//!
//! A plugin ships no page code. Its signed manifest names a capability and a
//! shape (table, list, facts or text); this module turns the capability's JSON
//! reply into plain strings in that shape. The browser and the terminal draw those
//! strings themselves, so nothing a plugin returns is ever treated as markup.

use crate::types::{PanelColumn, PanelView, PluginCommand};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

const MAX_ROWS: usize = 200;
const MAX_FACTS: usize = 100;
const MAX_CELL: usize = 500;
const MAX_TEXT: usize = 20_000;

fn clip(text: &str, max: usize, keep_lines: bool) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_control() && !(keep_lines && (c == '\n' || c == '\t')) {
                ' '
            } else {
                c
            }
        })
        .collect();
    if cleaned.chars().count() <= max {
        return cleaned;
    }
    let mut out: String = cleaned.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn cell(value: &Value) -> String {
    match value {
        Value::Null => "—".into(),
        Value::String(text) => clip(text, MAX_CELL, false),
        Value::Bool(flag) => if *flag { "yes" } else { "no" }.into(),
        Value::Number(number) => number.to_string(),
        other => clip(&other.to_string(), MAX_CELL, false),
    }
}

fn problem(message: String) -> Value {
    json!({"type": "error", "message": message})
}

fn at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        Some(value)
    } else {
        value.pointer(path)
    }
}

fn shaped(path: &str, wanted: &str) -> String {
    let place = if path.is_empty() { "the reply" } else { path };
    format!("The plugin's reply did not have {wanted} at {place}, which is what this view expects.")
}

fn columns_of(columns: &[PanelColumn], object: &Map<String, Value>) -> Vec<(String, String)> {
    if columns.is_empty() {
        return object
            .keys()
            .take(MAX_FACTS)
            .map(|key| (key.clone(), key.clone()))
            .collect();
    }
    columns
        .iter()
        .map(|c| (c.key.clone(), c.label.clone()))
        .collect()
}

/// A reply as the view describes it. A reply of the wrong shape becomes an
/// explanation, never a partial or misleading drawing.
pub fn render(view: Option<&PanelView>, value: &Value) -> Value {
    let Some(view) = view else {
        let pretty = serde_json::to_string_pretty(value).unwrap_or_default();
        return json!({"type": "text", "text": clip(&pretty, MAX_TEXT, true)});
    };
    match view {
        PanelView::Text { path } => match at(value, path) {
            Some(Value::String(text)) => {
                json!({"type": "text", "text": clip(text, MAX_TEXT, true)})
            }
            Some(other) if !other.is_null() => {
                let text = serde_json::to_string_pretty(other).unwrap_or_default();
                json!({"type": "text", "text": clip(&text, MAX_TEXT, true)})
            }
            _ => problem(shaped(path, "text")),
        },
        PanelView::Table { path, columns } => {
            let Some(Value::Array(rows)) = at(value, path) else {
                return problem(shaped(path, "a list"));
            };
            let shown = rows
                .iter()
                .take(MAX_ROWS)
                .map(|row| {
                    columns
                        .iter()
                        .map(|c| cell(row.get(&c.key).unwrap_or(&Value::Null)))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            json!({
                "type": "table",
                "columns": columns.iter().map(|c| json!({"key": c.key, "label": c.label})).collect::<Vec<_>>(),
                "rows": shown,
                "total": rows.len(),
                "truncated": rows.len() > MAX_ROWS,
            })
        }
        PanelView::List {
            path,
            title_key,
            detail_key,
        } => {
            let Some(Value::Array(rows)) = at(value, path) else {
                return problem(shaped(path, "a list"));
            };
            let items = rows
                .iter()
                .take(MAX_ROWS)
                .map(|row| {
                    json!({
                        "title": cell(row.get(title_key).unwrap_or(&Value::Null)),
                        "detail": detail_key.as_ref().and_then(|k| row.get(k)).map(cell).unwrap_or_default(),
                    })
                })
                .collect::<Vec<_>>();
            json!({"type": "list", "items": items, "total": rows.len(), "truncated": rows.len() > MAX_ROWS})
        }
        PanelView::Facts { path, columns } => {
            let Some(Value::Object(object)) = at(value, path) else {
                return problem(shaped(path, "an object"));
            };
            let facts = columns_of(columns, object)
                .into_iter()
                .map(|(key, label)| json!({"label": label, "value": cell(object.get(&key).unwrap_or(&Value::Null))}))
                .collect::<Vec<_>>();
            json!({"type": "facts", "facts": facts})
        }
    }
}

/// The same drawing for a terminal.
pub fn plain(rendered: &Value) -> String {
    match rendered["type"].as_str().unwrap_or("") {
        "text" => rendered["text"].as_str().unwrap_or("").to_string(),
        "error" => rendered["message"].as_str().unwrap_or("").to_string(),
        "facts" => {
            let facts = rendered["facts"].as_array().cloned().unwrap_or_default();
            let width = facts
                .iter()
                .map(|f| f["label"].as_str().unwrap_or("").chars().count())
                .max()
                .unwrap_or(0);
            facts
                .iter()
                .map(|f| {
                    format!(
                        "{:<width$}  {}",
                        f["label"].as_str().unwrap_or(""),
                        f["value"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        "list" => {
            let mut out = rendered["items"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|item| {
                    let detail = item["detail"].as_str().unwrap_or("");
                    if detail.is_empty() {
                        format!("- {}", item["title"].as_str().unwrap_or(""))
                    } else {
                        format!("- {} — {detail}", item["title"].as_str().unwrap_or(""))
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            if rendered["truncated"].as_bool() == Some(true) {
                out.push_str(&format!("\n… {} in all", rendered["total"]));
            }
            out
        }
        "table" => {
            let columns = rendered["columns"].as_array().cloned().unwrap_or_default();
            let rows = rendered["rows"].as_array().cloned().unwrap_or_default();
            let labels = columns
                .iter()
                .map(|c| c["label"].as_str().unwrap_or("").to_string())
                .collect::<Vec<_>>();
            let grid = rows
                .iter()
                .map(|row| {
                    row.as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .map(|c| c.as_str().unwrap_or("").to_string())
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let widths = (0..labels.len())
                .map(|i| {
                    grid.iter()
                        .map(|row| row.get(i).map_or(0, |c| c.chars().count()))
                        .chain(std::iter::once(labels[i].chars().count()))
                        .max()
                        .unwrap_or(0)
                })
                .collect::<Vec<_>>();
            let line = |cells: &[String]| {
                cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| format!("{:<w$}", c, w = widths[i]))
                    .collect::<Vec<_>>()
                    .join("  ")
                    .trim_end()
                    .to_string()
            };
            let mut out = vec![line(&labels)];
            out.extend(grid.iter().map(|row| line(row)));
            if rendered["truncated"].as_bool() == Some(true) {
                out.push(format!("… {} in all", rendered["total"]));
            }
            out.join("\n")
        }
        _ => String::new(),
    }
}

/// What the person typed, as the capability's input. Values are strings unless the
/// capability's input schema says a field is a number, integer or boolean.
pub fn command_input(
    command: &PluginCommand,
    typed: &BTreeMap<String, String>,
    input_schema: Option<&Value>,
) -> Result<Value, String> {
    let mut input = command
        .fixed
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for argument in &command.arguments {
        let value = typed.get(&argument.name).map(|v| v.trim()).unwrap_or("");
        if value.is_empty() {
            if argument.required {
                return Err(format!("{} is required", argument.label));
            }
            continue;
        }
        let kind = input_schema
            .and_then(|s| s.pointer(&format!("/properties/{}/type", argument.name)))
            .and_then(Value::as_str);
        let converted = match kind {
            Some("integer") => value
                .parse::<i64>()
                .map(Value::from)
                .map_err(|_| format!("{} must be a whole number", argument.label))?,
            Some("number") => value
                .parse::<f64>()
                .ok()
                .and_then(serde_json::Number::from_f64)
                .map(Value::Number)
                .ok_or_else(|| format!("{} must be a number", argument.label))?,
            Some("boolean") => match value {
                "true" | "yes" | "on" => Value::Bool(true),
                "false" | "no" | "off" => Value::Bool(false),
                _ => return Err(format!("{} must be yes or no", argument.label)),
            },
            _ => Value::String(value.to_string()),
        };
        input.insert(argument.name.clone(), converted);
    }
    Ok(Value::Object(input))
}

/// A typed line such as `ABC-12 urgent` split across the command's arguments,
/// with the last argument taking whatever is left.
pub fn split_line(command: &PluginCommand, line: &str) -> BTreeMap<String, String> {
    let mut typed = BTreeMap::new();
    let mut rest = line.trim();
    let count = command.arguments.len();
    for (index, argument) in command.arguments.iter().enumerate() {
        if rest.is_empty() {
            break;
        }
        if index + 1 == count {
            typed.insert(argument.name.clone(), rest.to_string());
            break;
        }
        let (word, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        typed.insert(argument.name.clone(), word.to_string());
        rest = tail.trim_start();
    }
    typed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PluginArgument;

    fn table() -> PanelView {
        PanelView::Table {
            path: "/items".into(),
            columns: vec![
                PanelColumn {
                    key: "id".into(),
                    label: "Id".into(),
                },
                PanelColumn {
                    key: "title".into(),
                    label: "Title".into(),
                },
            ],
        }
    }

    fn command() -> PluginCommand {
        PluginCommand {
            name: "lookup".into(),
            title: "Look up".into(),
            description: String::new(),
            capability: "get".into(),
            arguments: vec![
                PluginArgument {
                    name: "id".into(),
                    label: "Ticket".into(),
                    required: true,
                },
                PluginArgument {
                    name: "note".into(),
                    label: "Note".into(),
                    required: false,
                },
            ],
            fixed: Some(json!({"expand": true})),
            view: None,
        }
    }

    #[test]
    fn a_table_becomes_plain_strings_and_missing_cells_are_dashes() {
        let value = json!({"items": [{"id": 1, "title": "Fix"}, {"id": 2}]});
        let out = render(Some(&table()), &value);
        assert_eq!(out["type"], "table");
        assert_eq!(out["rows"], json!([["1", "Fix"], ["2", "—"]]));
        assert_eq!(out["total"], 2);
        let text = plain(&out);
        assert!(text.starts_with("Id  Title"), "{text}");
        assert!(text.contains("2   —"), "{text}");
    }

    #[test]
    fn markup_in_a_reply_stays_text_and_control_characters_are_removed() {
        let value =
            json!({"items": [{"id": "<img src=x onerror=alert(1)>", "title": "a\u{1b}[31mb\nc"}]});
        let out = render(Some(&table()), &value);
        // The page puts these in with textContent; here they must still be inert strings.
        assert_eq!(out["rows"][0][0], "<img src=x onerror=alert(1)>");
        assert_eq!(out["rows"][0][1], "a [31mb c");
    }

    #[test]
    fn a_reply_of_the_wrong_shape_is_explained_not_guessed() {
        let out = render(Some(&table()), &json!({"items": "nope"}));
        assert_eq!(out["type"], "error");
        assert!(out["message"].as_str().unwrap().contains("/items"));
        let out = render(
            Some(&PanelView::Facts {
                path: "".into(),
                columns: vec![],
            }),
            &json!([1]),
        );
        assert_eq!(out["type"], "error");
        let out = render(
            Some(&PanelView::Text {
                path: "/body".into(),
            }),
            &json!({}),
        );
        assert_eq!(out["type"], "error");
    }

    #[test]
    fn long_replies_are_bounded() {
        let rows = (0..500)
            .map(|n| json!({"id": n, "title": "x".repeat(2000)}))
            .collect::<Vec<_>>();
        let out = render(Some(&table()), &json!({"items": rows}));
        assert_eq!(out["rows"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(out["total"], 500);
        assert_eq!(out["truncated"], true);
        assert!(out["rows"][0][1].as_str().unwrap().chars().count() <= MAX_CELL);
        let big = render(None, &json!({"text": "y".repeat(100_000)}));
        assert!(big["text"].as_str().unwrap().chars().count() <= MAX_TEXT);
    }

    #[test]
    fn lists_facts_and_text_render() {
        let list = PanelView::List {
            path: "".into(),
            title_key: "name".into(),
            detail_key: Some("state".into()),
        };
        let out = render(
            Some(&list),
            &json!([{"name": "api", "state": "up"}, {"name": "db"}]),
        );
        assert_eq!(plain(&out), "- api — up\n- db");
        let facts = PanelView::Facts {
            path: "/svc".into(),
            columns: vec![PanelColumn {
                key: "region".into(),
                label: "Region".into(),
            }],
        };
        let out = render(
            Some(&facts),
            &json!({"svc": {"region": "eu", "secret": "hidden"}}),
        );
        assert_eq!(out["facts"], json!([{"label": "Region", "value": "eu"}]));
        let all = render(
            Some(&PanelView::Facts {
                path: "".into(),
                columns: vec![],
            }),
            &json!({"a": true, "b": null}),
        );
        assert_eq!(plain(&all), "a  yes\nb  —");
        let text = render(
            Some(&PanelView::Text {
                path: "/msg".into(),
            }),
            &json!({"msg": "hello"}),
        );
        assert_eq!(plain(&text), "hello");
        assert!(render(None, &json!({"a": 1}))["text"]
            .as_str()
            .unwrap()
            .contains("\"a\": 1"));
    }

    #[test]
    fn typed_values_become_the_capabilitys_input() {
        let typed = BTreeMap::from([("id".to_string(), " ABC-1 ".to_string())]);
        let input = command_input(&command(), &typed, None).unwrap();
        assert_eq!(input, json!({"expand": true, "id": "ABC-1"}));
        let error = command_input(&command(), &BTreeMap::new(), None).unwrap_err();
        assert!(error.contains("Ticket is required"), "{error}");
    }

    #[test]
    fn numbers_and_booleans_follow_the_input_schema() {
        let mut cmd = command();
        cmd.arguments = vec![
            PluginArgument {
                name: "count".into(),
                label: "Count".into(),
                required: true,
            },
            PluginArgument {
                name: "all".into(),
                label: "All".into(),
                required: false,
            },
        ];
        let schema =
            json!({"properties": {"count": {"type": "integer"}, "all": {"type": "boolean"}}});
        let typed = BTreeMap::from([
            ("count".to_string(), "5".to_string()),
            ("all".to_string(), "yes".to_string()),
        ]);
        assert_eq!(
            command_input(&cmd, &typed, Some(&schema)).unwrap(),
            json!({"expand": true, "count": 5, "all": true})
        );
        let bad = BTreeMap::from([("count".to_string(), "five".to_string())]);
        assert!(command_input(&cmd, &bad, Some(&schema)).is_err());
    }

    #[test]
    fn a_typed_line_fills_arguments_in_order_and_the_last_takes_the_rest() {
        let typed = split_line(&command(), "ABC-1 please look at this today");
        assert_eq!(typed["id"], "ABC-1");
        assert_eq!(typed["note"], "please look at this today");
        assert_eq!(split_line(&command(), "  ABC-1  ")["id"], "ABC-1");
        assert!(split_line(&command(), "").is_empty());
    }
}

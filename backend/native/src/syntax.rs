//! Bounded syntax observations. These are not compiler-resolved references.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use tree_sitter::{Language, Node, ParseOptions, Parser};

const MAX_NODES: usize = 100_000;
const MAX_ITEMS: usize = 100;
const MAX_IDENTIFIER_BYTES: usize = 96;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    pub name: String,
    pub kind: String,
    pub line: usize,
    pub byte_column: usize,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub language: &'static str,
    pub definitions: Vec<Location>,
    pub occurrences: Vec<Location>,
    pub imports: Vec<Location>,
    pub has_syntax_errors: bool,
    pub truncated: bool,
    pub visited_nodes: usize,
    pub semantic_resolution: bool,
}

pub(crate) fn grammar(path: &Path) -> Option<(&'static str, Language)> {
    Some(match path.extension()?.to_str()? {
        "rs" => ("rust", tree_sitter_rust::LANGUAGE.into()),
        "py" => ("python", tree_sitter_python::LANGUAGE.into()),
        "js" | "jsx" | "mjs" | "cjs" => ("javascript", tree_sitter_javascript::LANGUAGE.into()),
        "ts" => (
            "typescript",
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        ),
        "tsx" => ("tsx", tree_sitter_typescript::LANGUAGE_TSX.into()),
        "go" => ("go", tree_sitter_go::LANGUAGE.into()),
        "java" => ("java", tree_sitter_java::LANGUAGE.into()),
        "kt" | "kts" => ("kotlin", tree_sitter_kotlin_ng::LANGUAGE.into()),
        "c" | "h" => ("c", tree_sitter_c::LANGUAGE.into()),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" => ("cpp", tree_sitter_cpp::LANGUAGE.into()),
        _ => return None,
    })
}

fn is_identifier(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "identifier"
            | "type_identifier"
            | "field_identifier"
            | "property_identifier"
            | "simple_identifier"
            | "namespace_identifier"
    )
}
fn identifier(n: Node<'_>, source: &[u8]) -> Option<String> {
    let text = n.utf8_text(source).ok()?;
    (!text.is_empty()
        && text.len() <= MAX_IDENTIFIER_BYTES
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$')))
    .then(|| text.to_owned())
}
fn location(n: Node<'_>, name: String, kind: &str) -> Location {
    let point = n.start_position();
    Location {
        name,
        kind: kind.to_owned(),
        line: point.row + 1,
        byte_column: point.column,
        start_byte: n.start_byte(),
        end_byte: n.end_byte(),
    }
}
fn definition(n: Node<'_>) -> Option<Node<'_>> {
    if !matches!(
        n.kind(),
        "function_item"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "mod_item"
            | "type_item"
            | "const_item"
            | "static_item"
            | "function_definition"
            | "class_definition"
            | "function_declaration"
            | "method_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "type_spec"
            | "method_definition"
            | "constructor_declaration"
            | "object_declaration"
            | "variable_declarator"
            | "namespace_definition"
            | "struct_specifier"
            | "class_specifier"
            | "enum_specifier"
    ) {
        return None;
    }
    if let Some(name) = n.child_by_field_name("name") {
        return Some(name);
    }
    let mut declarator = n.child_by_field_name("declarator");
    for _ in 0..16 {
        let node = declarator?;
        if is_identifier(node) {
            return Some(node);
        }
        declarator = node
            .child_by_field_name("declarator")
            .or_else(|| node.child_by_field_name("name"));
    }
    None
}
fn import_kind(kind: &str) -> bool {
    matches!(
        kind,
        "use_declaration"
            | "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "import_header"
            | "import"
            | "preproc_include"
    )
}

pub fn inspect(
    path: &Path,
    source: &[u8],
    query: Option<&str>,
    mut check: impl FnMut() -> bool,
) -> Result<Observation, String> {
    let (language, grammar) = grammar(path).ok_or("unsupported source language")?;
    if std::str::from_utf8(source).is_err() {
        return Err("source is not UTF-8".into());
    }
    if query.is_some_and(|q| {
        q.is_empty()
            || q.len() > MAX_IDENTIFIER_BYTES
            || !q
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
    }) {
        return Err("query must be a bounded identifier".into());
    }
    if check() {
        return Err("syntax observation cancelled or expired".into());
    }
    let mut parser = Parser::new();
    parser.set_language(&grammar).map_err(|e| e.to_string())?;
    let mut progress = |_: &tree_sitter::ParseState| check();
    let tree = parser
        .parse_with_options(
            &mut |offset, _| &source[offset.min(source.len())..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .ok_or("syntax parse cancelled or failed")?;
    let root = tree.root_node();
    let mut out = Observation {
        language,
        definitions: Vec::new(),
        occurrences: Vec::new(),
        imports: Vec::new(),
        has_syntax_errors: root.has_error(),
        truncated: false,
        visited_nodes: 0,
        semantic_resolution: false,
    };
    let mut cursor = root.walk();
    let mut import_depth: Option<usize> = None;
    let mut depth = 0usize;
    let mut definition_spans = BTreeSet::new();
    loop {
        if check() {
            return Err("syntax observation cancelled or expired".into());
        }
        if out.visited_nodes >= MAX_NODES {
            out.truncated = true;
            break;
        }
        out.visited_nodes += 1;
        let node = cursor.node();
        if node.is_named() && import_kind(node.kind()) && import_depth.is_none() {
            import_depth = Some(depth);
        }
        if let Some(name_node) = definition(node) {
            if let Some(name) = identifier(name_node, source) {
                definition_spans.insert((name_node.start_byte(), name_node.end_byte()));
                if query.is_none_or(|q| q == name) {
                    if out.definitions.len() < MAX_ITEMS {
                        out.definitions.push(location(name_node, name, node.kind()));
                    } else {
                        out.truncated = true;
                    }
                }
            }
        }
        if is_identifier(node) {
            if let Some(name) = identifier(node, source) {
                if import_depth.is_some() && query.is_none_or(|q| q == name) {
                    if out.imports.len() < MAX_ITEMS {
                        out.imports
                            .push(location(node, name.clone(), "import_identifier"));
                    } else {
                        out.truncated = true;
                    }
                }
                if !definition_spans.contains(&(node.start_byte(), node.end_byte()))
                    && query.is_none_or(|q| q == name)
                {
                    if out.occurrences.len() < MAX_ITEMS {
                        out.occurrences.push(location(node, name, node.kind()));
                    } else {
                        out.truncated = true;
                    }
                }
            }
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if import_depth == Some(depth) {
                import_depth = None;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(out);
            }
            depth -= 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn syntax_observes_real_nodes_across_languages() {
        for (path, source, name) in [
            (
                "a.rs",
                "fn greet() {} fn caller() { greet(); } // fn fake() {}",
                "greet",
            ),
            (
                "a.py",
                "def greet():\n    pass\ngreet()\n# def fake():",
                "greet",
            ),
            (
                "a.js",
                "function greet() {} greet(); // function fake() {}",
                "greet",
            ),
            ("a.ts", "function greet(): void {} greet();", "greet"),
            (
                "a.tsx",
                "function greet() { return <div/>; } greet();",
                "greet",
            ),
            (
                "a.go",
                "package main\nfunc greet() {}\nfunc main(){greet()}",
                "greet",
            ),
            (
                "a.java",
                "class Demo { void greet() {} void call(){greet();} }",
                "greet",
            ),
            ("a.kt", "fun greet() {}\nfun call() { greet() }", "greet"),
            ("a.c", "void greet() {}\nint main(){greet();}", "greet"),
            ("a.cpp", "void greet() {}\nint main(){greet();}", "greet"),
        ] {
            let obs = inspect(Path::new(path), source.as_bytes(), Some(name), || false).unwrap();
            assert!(!obs.has_syntax_errors, "{path}: {obs:?}");
            assert_eq!(obs.definitions.len(), 1, "{path}: {obs:?}");
            assert!(!obs.occurrences.is_empty(), "{path}: {obs:?}");
            assert!(!obs.semantic_resolution);
        }
    }
    #[test]
    fn comments_strings_cancellation_and_syntax_errors() {
        let source = b"fn real() { let s = \"fake\"; } // fn fake() {}";
        let obs = inspect(Path::new("a.rs"), source, Some("fake"), || false).unwrap();
        assert!(obs.definitions.is_empty() && obs.occurrences.is_empty());
        assert!(inspect(Path::new("a.rs"), source, None, || true).is_err());
        assert!(
            inspect(Path::new("a.rs"), b"fn {", None, || false)
                .unwrap()
                .has_syntax_errors
        );
        assert!(inspect(Path::new("a.txt"), source, None, || false).is_err());
    }
}

//! Operator-installed, one-shot rust-analyzer client. Invoke via Jani's
//! existing governed command broker, not via the native read authority.
//! This process is NOT a sandbox. Its caller must supply execution isolation.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};
use url::Url;

const MAX_FRAME: usize = 1_048_576;
const MAX_HEADER: usize = 8192;
const MAX_FRAMES: usize = 512;
const MAX_RESULTS: usize = 100;
const MAX_SOURCE: u64 = 262_144;
const TIMEOUT: Duration = Duration::from_secs(35);

fn read_frame(reader: &mut impl BufRead) -> Result<Value, String> {
    let mut header_bytes = 0;
    let mut length = None;
    loop {
        let mut line = Vec::new();
        let n = reader
            .by_ref()
            .take((MAX_HEADER - header_bytes) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?;
        header_bytes += n;
        if n == 0 || !line.ends_with(b"\r\n") {
            return Err("invalid or incomplete LSP header".into());
        }
        if line == b"\r\n" {
            break;
        }
        if header_bytes >= MAX_HEADER {
            return Err("LSP header limit exceeded".into());
        }
        let text = std::str::from_utf8(&line).map_err(|_| "non-UTF8 LSP header")?;
        let (name, value) = text
            .trim_end()
            .split_once(':')
            .ok_or("invalid LSP header")?;
        if name.eq_ignore_ascii_case("Content-Length") {
            if length.is_some() {
                return Err("duplicate LSP content length".into());
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid LSP content length")?,
            );
        }
    }
    let size = length
        .filter(|n| *n > 0 && *n <= MAX_FRAME)
        .ok_or("LSP frame size refused")?;
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

fn write_frame(writer: &mut impl Write, value: &Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FRAME {
        return Err("outbound LSP frame too large".into());
    }
    write!(writer, "Content-Length: {}\r\n\r\n", bytes.len()).map_err(|e| e.to_string())?;
    writer.write_all(&bytes).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

struct Session {
    child: Child,
    tx: SyncSender<Value>,
    rx: Receiver<Result<Value, String>>,
    deadline: Instant,
    next_id: u64,
    ready_observed: bool,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Session {
    fn start(root: &Path) -> Result<Self, String> {
        let mut child = Command::new("rust-analyzer")
            .current_dir(root)
            .env("CARGO_NET_OFFLINE", "true")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start operator-installed rust-analyzer: {e}"))?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let (tx, input) = mpsc::sync_channel::<Value>(8);
        let (output, rx) = mpsc::sync_channel(16);
        std::thread::spawn(move || {
            while let Ok(message) = input.recv() {
                if write_frame(&mut stdin, &message).is_err() {
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            for _ in 0..MAX_FRAMES {
                let value = read_frame(&mut reader);
                let failed = value.is_err();
                if output.send(value).is_err() || failed {
                    return;
                }
            }
            let _ = output.send(Err("LSP frame count exceeded".into()));
        });
        Ok(Self {
            child,
            tx,
            rx,
            deadline: Instant::now() + TIMEOUT,
            next_id: 1,
            ready_observed: false,
        })
    }
    fn send(&self, value: Value) -> Result<(), String> {
        self.tx
            .try_send(value)
            .map_err(|_| "LSP input queue unavailable".into())
    }
    fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        loop {
            let remaining = self
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or("LSP deadline exceeded")?;
            let value = self
                .rx
                .recv_timeout(remaining)
                .map_err(|_| "LSP response timeout or disconnect")??;
            if value["id"] == id && value.get("method").is_none() {
                if let Some(error) = value.get("error") {
                    return Err(format!("LSP request failed: code {}", error["code"]));
                }
                return value
                    .get("result")
                    .cloned()
                    .ok_or("LSP response missing result".into());
            }
            if value["method"] == "experimental/serverStatus" {
                self.ready_observed = value["params"]["quiescent"] == true;
            }
            // Do not perform server-requested actions, file edits or commands.
            // The only supported server request is configuration lookup.
            if value.get("method").is_some() && value.get("id").is_some() {
                let response = if value["method"] == "workspace/configuration" {
                    let count = value["params"]["items"].as_array().map_or(0, Vec::len);
                    if count > 100 {
                        return Err("LSP configuration request too large".into());
                    }
                    json!({"jsonrpc":"2.0","id":value["id"],"result":vec![Value::Null;count]})
                } else {
                    json!({"jsonrpc":"2.0","id":value["id"],"error":{"code":-32601,"message":"unsupported server request"}})
                };
                self.send(response)?;
            }
        }
    }
}

fn checked_file(root: &Path, relative: &str) -> Result<PathBuf, String> {
    if relative.contains(['\\', ':'])
        || relative.chars().any(char::is_control)
        || relative
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err("invalid canonical relative source path".into());
    }
    jani_core::config::validate_relative(Path::new(relative))?;
    let mut current = root.to_owned();
    for component in Path::new(relative).components() {
        current.push(component.as_os_str());
        let info = std::fs::symlink_metadata(&current).map_err(|e| e.to_string())?;
        if info.file_type().is_symlink() {
            return Err("symlinked source path refused".into());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if info.file_attributes() & 0x400 != 0 {
                return Err("reparse point refused".into());
            }
        }
    }
    if !current.is_file()
        || !current
            .canonicalize()
            .map_err(|e| e.to_string())?
            .starts_with(root)
    {
        return Err("source path outside worktree".into());
    }
    Ok(current)
}

fn uri_path(root: &Path, uri: &str) -> Option<String> {
    let path = Url::parse(uri).ok()?.to_file_path().ok()?;
    let relative = path
        .strip_prefix(root)
        .ok()?
        .components()
        .map(|component| {
            let part = component.as_os_str().to_str()?;
            (!part.contains('\\')).then_some(part)
        })
        .collect::<Option<Vec<_>>>()?
        .join("/");
    checked_file(root, &relative).ok()?;
    Some(relative)
}

fn range(value: &Value) -> Option<Value> {
    for endpoint in ["start", "end"] {
        for key in ["line", "character"] {
            if value[endpoint][key].as_u64()? > u32::MAX as u64 {
                return None;
            }
        }
    }
    let start = (
        value["start"]["line"].as_u64()?,
        value["start"]["character"].as_u64()?,
    );
    let end = (
        value["end"]["line"].as_u64()?,
        value["end"]["character"].as_u64()?,
    );
    if start > end {
        return None;
    }
    Some(
        json!({"start": {"line":value["start"]["line"],"character":value["start"]["character"]},
                "end":{"line":value["end"]["line"],"character":value["end"]["character"]}}),
    )
}

fn locations(root: &Path, result: &Value) -> (Vec<Value>, bool) {
    let raw = result
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(result));
    let mut filtered = Vec::new();
    for value in raw {
        let uri = value["uri"]
            .as_str()
            .or_else(|| value["targetUri"].as_str());
        let location = value
            .get("range")
            .or_else(|| value.get("targetSelectionRange"));
        if let (Some(uri), Some(location)) = (uri, location) {
            if let (Some(path), Some(range)) = (uri_path(root, uri), range(location)) {
                if filtered.len() < MAX_RESULTS {
                    filtered.push(json!({"path":path,"range":range}));
                }
            }
        }
    }
    let incomplete = !result.is_null() && raw.len() != filtered.len();
    (filtered, incomplete)
}

fn symbols(root: &Path, path: &str, result: &Value) -> (Vec<Value>, bool) {
    let mut stack: Vec<&Value> = result.as_array().into_iter().flatten().rev().collect();
    let mut out = Vec::new();
    let mut incomplete = false;
    let mut count = 0;
    while let Some(value) = stack.pop() {
        count += 1;
        if count > 1000 || out.len() >= MAX_RESULTS {
            incomplete = true;
            break;
        }
        let name = value["name"]
            .as_str()
            .filter(|s| s.len() <= 128 && !s.chars().any(char::is_control));
        let source_path = match value.pointer("/location/uri").and_then(Value::as_str) {
            Some(uri) => uri_path(root, uri),
            None => Some(path.to_owned()),
        };
        let location = value
            .get("selectionRange")
            .or_else(|| value.pointer("/location/range"));
        if let (Some(name), Some(path), Some(location), Some(kind)) =
            (name, source_path, location, value["kind"].as_u64())
        {
            if let Some(range) = range(location) {
                out.push(json!({"name":name,"kind":kind,"path":path,"range":range}));
            } else {
                incomplete = true;
            }
        } else {
            incomplete = true;
        }
        if let Some(children) = value["children"].as_array() {
            if stack.len() + children.len() > 1000 {
                incomplete = true;
                break;
            }
            stack.extend(children.iter().rev());
        }
    }
    (out, incomplete)
}

fn read_document(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(MAX_SOURCE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_SOURCE {
        return Err("LSP source size exceeded".into());
    }
    Ok(bytes)
}

// rust-analyzer can initially treat a module opened alone as detached.
// Prime at most the conventional library/binary roots of the nearest Cargo
// package before opening the requested module. All paths are revalidated.
fn prime_crate(session: &Session, root: &Path, target: &Path) -> Result<(), String> {
    for ancestor in target.parent().into_iter().flat_map(Path::ancestors) {
        let Ok(relative) = ancestor.strip_prefix(root) else {
            break;
        };
        let manifest = relative.join("Cargo.toml");
        let Ok(uri) = Url::from_file_path(root.join(&manifest)) else {
            continue;
        };
        if uri_path(root, uri.as_str()).is_none() {
            continue;
        }
        for entry in ["src/lib.rs", "src/main.rs"] {
            let candidate = root.join(relative).join(entry);
            if candidate == target {
                continue;
            }
            let Ok(uri) = Url::from_file_path(&candidate) else {
                continue;
            };
            if uri_path(root, uri.as_str()).is_none() {
                continue;
            }
            let Ok(bytes) = read_document(&candidate) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            session.send(
                json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{
                "textDocument":{"uri":uri.as_str(),"languageId":"rust","version":1,"text":text}}}),
            )?;
        }
        break;
    }
    Ok(())
}

fn run() -> Result<Value, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let method = args.first().map(String::as_str).ok_or(
        "usage: jani-lsp symbols PATH | definition|references|type-definition PATH LINE CHARACTER",
    )?;
    let rpc = match method {
        "symbols" => "textDocument/documentSymbol",
        "definition" => "textDocument/definition",
        "references" => "textDocument/references",
        "type-definition" => "textDocument/typeDefinition",
        _ => return Err("unsupported LSP method".into()),
    };
    if args.len() != if method == "symbols" { 2 } else { 4 } {
        return Err("invalid LSP argument count".into());
    }
    let root = std::env::current_dir()
        .map_err(|e| e.to_string())?
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let path = checked_file(&root, &args[1])?;
    if path.extension().and_then(|x| x.to_str()) != Some("rs") {
        return Err("initial LSP adapter supports Rust only".into());
    }
    let bytes = read_document(&path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "LSP source is not UTF-8")?;
    let root_uri = Url::from_directory_path(&root).map_err(|_| "invalid root URI")?;
    let uri = Url::from_file_path(&path).map_err(|_| "invalid file URI")?;
    let mut params = json!({"textDocument":{"uri":uri.as_str()}});
    if method != "symbols" {
        let line: usize = args[2].parse().map_err(|_| "invalid zero-based line")?;
        let character: usize = args[3]
            .parse()
            .map_err(|_| "invalid zero-based UTF-16 character")?;
        let source_line = text.split('\n').nth(line).ok_or("line outside document")?;
        let mut utf16 = 0usize;
        let mut boundary = character == 0;
        for ch in source_line.trim_end_matches('\r').chars() {
            utf16 += ch.len_utf16();
            boundary |= character == utf16;
        }
        if !boundary {
            return Err("character outside document or inside UTF-16 surrogate pair".into());
        }
        params["position"] = json!({"line":line,"character":character});
        if method == "references" {
            params["context"] = json!({"includeDeclaration":true});
        }
    }
    let mut session = Session::start(&root)?;
    let initialized = session.request(
        "initialize",
        json!({
            "processId":std::process::id(),"rootUri":root_uri.as_str(),
            "workspaceFolders":[{"uri":root_uri.as_str(),"name":"workspace"}],
            "capabilities":{"general":{"positionEncodings":["utf-16"]},
                "textDocument":{"documentSymbol":{"hierarchicalDocumentSymbolSupport":true}},
                "experimental":{"serverStatusNotification":true}},
            "initializationOptions":{"cargo":{"buildScripts":{"enable":false},"autoreload":false},
                "procMacro":{"enable":false},"checkOnSave":false}
        }),
    )?;
    if initialized
        .pointer("/capabilities/positionEncoding")
        .and_then(Value::as_str)
        .is_some_and(|encoding| encoding != "utf-16")
    {
        return Err("language server did not negotiate UTF-16 positions".into());
    }
    session.send(json!({"jsonrpc":"2.0","method":"initialized","params":{}}))?;
    prime_crate(&session, &root, &path)?;
    session.send(
        json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{
        "uri":uri.as_str(),"languageId":"rust","version":1,"text":text}}}),
    )?;
    let mut result = Value::Null;
    for _ in 0..10 {
        match session.request(rpc, params.clone()) {
            Ok(value) => {
                result = value;
            }
            Err(error) if error.contains("-32801") || error.contains("-32800") => {}
            Err(error) => return Err(error),
        }
        if !result.is_null() && !result.as_array().is_some_and(Vec::is_empty) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let (observations, filtered) = if method == "symbols" {
        symbols(&root, &args[1], &result)
    } else {
        locations(&root, &result)
    };
    let ready = session.ready_observed;
    let _ = session.request("shutdown", Value::Null);
    let _ = session.send(json!({"jsonrpc":"2.0","method":"exit"}));
    Ok(
        json!({"server":"rust-analyzer","method":rpc,"source":args[1],
        "sourceSha256":jani_native::digest(&bytes),"positionEncoding":"utf-16",
        "observations":observations,"serverReadyObserved":ready,"filteredOrTruncated":filtered,
        "complete":false,"requiresVerification":true}),
    )
}

fn main() {
    match run() {
        Ok(result) => println!("{}", result),
        Err(error) => {
            eprintln!("jani-lsp: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_rejects_duplicate_oversize_and_invalid_headers() {
        let value = json!({"jsonrpc":"2.0","id":1,"result":null});
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &value).unwrap();
        assert_eq!(read_frame(&mut std::io::Cursor::new(bytes)).unwrap(), value);
        for bad in [
            "Content-Length: 9999999\r\n\r\n",
            "Content-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            "Content-Length: 1\n\nx",
        ] {
            assert!(read_frame(&mut std::io::Cursor::new(bad.as_bytes())).is_err());
        }
    }
}

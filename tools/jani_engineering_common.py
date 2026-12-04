"""Shared bounded helpers for opt-in engineering MCP adapters.

These are trusted operator services, not an OS sandbox. No model-controlled
executables, arbitrary shell, external hosts or file destinations.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import queue
import threading
import sys
import time

MAX_MESSAGE = 65536

def strict_json(raw):
    def pairs(items):
        d = {}
        for k, v in items:
            if k in d:
                raise ValueError("duplicate JSON field")
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def name(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", value), "invalid identifier")
    return value

def exact(obj, required=(), optional=()):
    require(isinstance(obj, dict) and set(required) <= set(obj) <= set(required) | set(optional), "invalid arguments")
    return obj

def read_bytes(path, limit):
    require(path.is_file() and not path.is_symlink(), "regular file required")
    with path.open("rb") as f:
        data = f.read(limit+1)
    require(len(data) <= limit, "file exceeds limit")
    return data

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def operator_path(value, root, directory=False):
    path = Path(value)
    require(path.is_absolute() and path.resolve() == path, "operator path must be absolute and canonical")
    require(not path.is_relative_to(root), "operator configuration/evidence must be outside worktree")
    require(path.is_dir() if directory else path.is_file(), "operator path missing")
    require(not path.stat().st_mode & 0o022, "operator path writable by group/others")
    return path

def load_config(path):
    root = Path.cwd().resolve()
    path = operator_path(path, root)
    cfg = strict_json(read_bytes(path, MAX_MESSAGE))
    exact(cfg, ("version", "workspace", "artifacts"), ("services", "browser", "edge"))
    require(cfg["version"] == 1 and Path(cfg["workspace"]) == root, "workspace scope mismatch")
    artifacts = operator_path(cfg["artifacts"], root, directory=True)
    require(not any(artifacts.iterdir()), "artifact directory must start empty")
    return root, artifacts, cfg

def clean_env():
    allowed = ("PATH","LANG","LC_ALL","TZ","TMPDIR","HOME","XDG_CACHE_HOME","XDG_CONFIG_HOME","SYSTEMROOT","WINDIR")
    return {k:v for k,v in os.environ.items() if k in allowed}

def scrub(text):
    # Best-effort only; trusted fixture data and Jani egress controls remain necessary.
    text = re.sub(r"(?i)(authorization:\s*bearer\s+)[^\s]+", r"\1[redacted]", text)
    text = re.sub(r"(?i)((?:api[_-]?key|password|token|secret)\s*[:=]\s*)[^\s,;]+", r"\1[redacted]", text)
    return text[:12000]

def artifact(directory, label, extension, raw):
    name(label)
    require(len(raw) <= 16*1024*1024, "artifact too large")
    path = directory / (label + "." + extension)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw)
    return {"artifact":path.name, "sha256":digest(raw), "bytes":len(raw)}

def tool(name_, description, properties, required=(), readonly=False):
    return {"name":name_,"description":description,
            "inputSchema":{"type":"object","properties":properties,"required":list(required),"additionalProperties":False},
            "annotations":{"readOnlyHint":readonly}}

STR = {"type":"string","maxLength":1024}
ID = {"type":"string","pattern":"^[a-zA-Z0-9_-]{1,48}$"}
def serve(adapter):
    initialized = False
    calls = 0
    started = time.monotonic()
    incoming=queue.Queue(maxsize=4)
    def reader():
        while True:
            raw=sys.stdin.buffer.readline(MAX_MESSAGE+1)
            incoming.put(raw)
            if not raw or len(raw)>MAX_MESSAGE:break
    threading.Thread(target=reader,daemon=True).start()
    try:
        while calls < 256 and time.monotonic()-started < 1800:
            try:raw=incoming.get(timeout=min(300,max(0.01,1800-(time.monotonic()-started))))
            except queue.Empty:break
            if not raw:break
            require(len(raw)<=MAX_MESSAGE and raw.endswith(b"\n"), "message limit")
            req = strict_json(raw)
            if "id" not in req:
                continue
            rid = req["id"]
            try:
                method = req.get("method")
                if method == "initialize" and not initialized:
                    initialized = True
                    result = {"protocolVersion":"2025-06-18","capabilities":{"tools":{}},
                              "serverInfo":{"name":"jani-engineering","version":"1.0"}}
                elif initialized and method == "tools/list":
                    result = {"tools":adapter.tools()}
                elif initialized and method == "ping":
                    result = {}
                elif initialized and method == "tools/call":
                    calls += 1
                    try:
                        data = adapter.call(req["params"]["name"], req["params"].get("arguments",{}))
                        block=data.pop("_inline_image",None)
                        blocks=[{"type":"text","text":json.dumps(data,allow_nan=False)}]
                        if block is not None:blocks.append(block)
                        result = {"content":blocks,"isError":False}
                    except Exception as exc:
                        result = {"content":[{"type":"text","text":json.dumps({"error":scrub(str(exc))})}],"isError":True}
                else:
                    raise ValueError("unsupported MCP request")
                response = {"jsonrpc":"2.0","id":rid,"result":result}
            except (ValueError, KeyError, TypeError) as exc:
                response = {"jsonrpc":"2.0","id":rid,"error":{"code":-32602,"message":scrub(str(exc))}}
            encoded = json.dumps(response,allow_nan=False)
            require(len(encoded.encode()) <= 800000, "response exceeds limit")
            print(encoded,flush=True)
    finally:
        adapter.close()

#!/usr/bin/env python3
"""Offline MiniLM-compatible ONNX embeddings for Jani's governed dense retrieval.

Run only as a separately authorized command in the intended worktree. The
operator supplies trusted local model/tokenizer files and explicit input paths.
No download, service, or credential access is implemented.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

MAX_FILES = 128
MAX_SOURCE = 1_000_000
MAX_CHUNKS = 8
MAX_SEQUENCE = 256
MAX_ARTIFACT = 24 * 1024 * 1024
PROTECTED = {".git", ".jani", ".env", ".ssh", ".aws", ".azure", ".agents", ".gnupg", ".netrc", ".npmrc", ".git-credentials",
             "node_modules", "target", ".venv", "venv", "__pycache__"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_path(root, relative, *, output=False):
    parts = relative.split("/")
    if (not relative or len(relative) > 1024 or "\\" in relative or ":" in relative
            or any(ord(c) < 32 for c in relative)
            or any(p in ("", ".", "..") for p in parts)):
        raise ValueError("canonical relative path required")
    for p in parts:
        low = p.lower()
        if (low in PROTECTED or low.startswith(".env.") or low.endswith((".key", ".pem", ".p12", ".pfx"))
                or low.endswith((".keystore", ".jks")) or "secret" in low or "private_key" in low
                or low in {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "credentials.txt", "credentials.json"}):
            raise ValueError("protected path refused")
    current = root
    for i, part in enumerate(parts):
        current = current / part
        if current.is_symlink():
            raise ValueError("symlink path refused")
        if i < len(parts) - 1 and not current.is_dir():
            raise ValueError("parent directory must exist")
    if output:
        if current.exists():
            raise ValueError("refusing to replace existing artifact")
    elif not current.is_file():
        raise ValueError("source file missing")
    if not current.resolve().is_relative_to(root):
        raise ValueError("path escapes workspace")
    return current


def read_bounded(path, limit):
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file exceeds byte limit")
    return data


class Embedder:
    def __init__(self, model_dir):
        # Imports occur only after explicit operator invocation.
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.np = np
        directory = model_dir.resolve(strict=True)
        model = directory / "model.onnx"
        tokenizer = directory / "tokenizer.json"
        if model.is_symlink() or tokenizer.is_symlink():
            raise ValueError("trusted model files must not be symlinks")
        model_bytes = read_bounded(model, 512 * 1024 * 1024)
        tokenizer_bytes = read_bounded(tokenizer, 8 * 1024 * 1024)
        self.model_id = sha((sha(model_bytes) + ":" + sha(tokenizer_bytes)
                             + ":meanpool-l2-256-v1").encode())
        self.model_sha256 = sha(model_bytes)
        self.tokenizer_sha256 = sha(tokenizer_bytes)
        self.tokenizer = Tokenizer.from_str(tokenizer_bytes.decode("utf-8"))
        self.tokenizer.enable_truncation(max_length=MAX_SEQUENCE)
        self.tokenizer.enable_padding()
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        self.session = ort.InferenceSession(model_bytes, sess_options=options,
                                            providers=["CPUExecutionProvider"])
        del model_bytes
        self.inputs = {x.name for x in self.session.get_inputs()}
        if not {"input_ids", "attention_mask"} <= self.inputs or not self.inputs <= {
                "input_ids", "attention_mask", "token_type_ids"}:
            raise ValueError("unsupported local encoder input schema")

    def encode(self, texts):
        np = self.np
        encoded = self.tokenizer.encode_batch(texts)
        values = {
            "input_ids": np.asarray([x.ids for x in encoded], dtype=np.int64),
            "attention_mask": np.asarray([x.attention_mask for x in encoded], dtype=np.int64),
            "token_type_ids": np.asarray([x.type_ids for x in encoded], dtype=np.int64),
        }
        hidden = self.session.run(None, {k: values[k] for k in self.inputs})[0]
        if hidden.ndim != 3 or hidden.shape[:2] != values["attention_mask"].shape:
            raise ValueError("expected token-level encoder output")
        mask = values["attention_mask"][..., None]
        pooled = (hidden * mask).sum(axis=1) / mask.sum(axis=1).clip(min=1)
        norms = np.linalg.norm(pooled, axis=1, keepdims=True)
        if not np.isfinite(pooled).all() or (norms <= 0).any():
            raise ValueError("invalid embedding output")
        return (pooled / norms).astype(float).tolist(), any(bool(x.overflowing) for x in encoded)


def chunks(path, text):
    # Bound each document to eight overlapping character chunks. The
    # tokenizer additionally truncates each to 256 model tokens.
    prefix = "Source: " + re.sub(r"([a-z])([A-Z])", r"\1 \2", path.replace("_", " ")) + "\n"
    width = 1400
    stride = 1100
    if not text:
        return [prefix]
    return [prefix + text[start:start + width] for start in range(0, min(len(text), stride * MAX_CHUNKS), stride)]


def write_new(path, value):
    raw = (json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode()
    if len(raw) > MAX_ARTIFACT:
        raise ValueError("artifact exceeds byte limit")
    # Exclusive creation: never silently replace an operator's artifact.
    with path.open("xb") as f:
        f.write(raw)
    return sha(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    sub = parser.add_subparsers(dest="mode", required=True)
    build = sub.add_parser("build")
    build.add_argument("--out", required=True)
    build.add_argument("paths", nargs="+")
    query = sub.add_parser("query")
    query.add_argument("--out", required=True)
    query.add_argument("text")
    args = parser.parse_args()
    root = Path.cwd().resolve()
    out = checked_path(root, args.out, output=True)
    encoder = Embedder(args.model)
    identity = {"modelId": encoder.model_id, "modelSha256": encoder.model_sha256,
                "tokenizerSha256": encoder.tokenizer_sha256, "pooling": "meanpool-l2-256-v1"}
    if args.mode == "build":
        if not 1 <= len(args.paths) <= MAX_FILES or len(set(args.paths)) != len(args.paths):
            raise ValueError("provide 1..128 distinct explicit source paths")
        docs = []
        for relative in args.paths:
            path = checked_path(root, relative)
            data = read_bounded(path, MAX_SOURCE)
            text = data.decode("utf-8")
            embeddings, token_truncated = encoder.encode(chunks(relative, text))
            # Check that the exact embedded bytes still match the worktree.
            if read_bounded(path, MAX_SOURCE) != data:
                raise ValueError("source changed during embedding")
            docs.append({"path": relative, "sha256": sha(data), "vectors": embeddings,
                         "sourceTruncated": token_truncated or len(text) > 1400 + 1100 * (MAX_CHUNKS - 1)})
        result = {"format": "jani.dense-index/v1", **identity,
                  "workspaceRoot": root.as_uri(), "documents": docs}
        summary = {"documents": len(docs)}
    else:
        if not args.text.strip() or len(args.text.encode()) > 4096:
            raise ValueError("query must be 1..4096 bytes")
        vectors, truncated = encoder.encode([args.text])
        if truncated:
            raise ValueError("query exceeds encoder token limit")
        vector = vectors[0]
        result = {"format": "jani.dense-query/v1", **identity,
                  "querySha256": sha(args.text.encode()), "vector": vector}
        summary = {"dimensions": len(vector)}
    digest = write_new(out, result)
    print(json.dumps({**summary, "artifact": args.out, "sha256": digest,
                      "modelId": encoder.model_id, "networkUsedByHelper": False}))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"jani-semantic-embed: {exc}", file=sys.stderr)
        sys.exit(1)

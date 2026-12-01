#!/usr/bin/env python3
"""Sign and verify Jani release manifests with in-process Ed25519 verification."""
import argparse
import json
import re
import sys
from pathlib import Path

DOMAIN = b"jani-release-manifest/v2\0"
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
HEX_SIGNATURE = re.compile(r"^[0-9a-fA-F]{128}$")


def signing_bytes(manifest):
    unsigned = dict(manifest)
    unsigned.pop("signature", None)
    canonical = json.dumps(
        unsigned,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return DOMAIN + canonical


def parse_trust_key(spec):
    key_id, separator, value = spec.partition(":")
    if not separator:
        key_id, value = "default", key_id
    key_id, value = key_id.strip(), value.strip()
    if not key_id or not HEX64.fullmatch(value):
        raise ValueError("update keys must be ID:HEX or HEX with a 32-byte public key")
    return key_id, value.lower()


def crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey,
        )
    except ImportError as error:
        raise ValueError("release signing requires cryptography; install tools/requirements-release.txt") from error
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def load_private_key(private_key):
    _, serialization, key_type, _ = crypto()
    data = Path(private_key).read_bytes()
    loader = serialization.load_pem_private_key if data.startswith(b"-----BEGIN ") else serialization.load_der_private_key
    key = loader(data, password=None)
    if not isinstance(key, key_type):
        raise ValueError("private key is not an Ed25519 key")
    return key


def public_key_hex(private_key):
    return load_private_key(private_key).public_key().public_bytes_raw().hex()


def sign_manifest(manifest, private_key, key_id):
    if not key_id or key_id.strip() != key_id:
        raise ValueError("release key id must be nonempty and have no surrounding whitespace")
    signature = load_private_key(private_key).sign(signing_bytes(manifest))
    signed = dict(manifest)
    signed["signature"] = {"keyId": key_id, "value": signature.hex()}
    return signed


def verify_manifest(manifest, trusted_keys):
    signature = manifest.get("signature")
    if not isinstance(signature, dict) or set(signature) != {"keyId", "value"}:
        raise ValueError("release manifest is unsigned or has an invalid signature object")
    key_id = signature["keyId"]
    value = signature["value"]
    if not isinstance(key_id, str) or not key_id or not isinstance(value, str) or not HEX_SIGNATURE.fullmatch(value):
        raise ValueError("release manifest has an invalid signature")
    matching = [hex_value for spec in trusted_keys for name, hex_value in [parse_trust_key(spec)] if name == key_id]
    if not matching:
        raise ValueError(f"no trusted release key with id '{key_id}'")
    message = signing_bytes(manifest)
    invalid_signature, _, _, key_type = crypto()
    for hex_value in matching:
        try:
            key_type.from_public_bytes(bytes.fromhex(hex_value)).verify(bytes.fromhex(value), message)
            return key_id
        except (invalid_signature, ValueError):
            continue
    raise ValueError("release manifest signature verification failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    public = commands.add_parser("public-key")
    public.add_argument("--key", type=Path, required=True)
    sign = commands.add_parser("sign")
    sign.add_argument("--manifest", type=Path, required=True)
    sign.add_argument("--key", type=Path, required=True)
    sign.add_argument("--key-id", required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--update-key", action="append", required=True)
    args = parser.parse_args()
    try:
        if args.command == "public-key":
            print(public_key_hex(args.key))
        elif args.command == "sign":
            manifest = json.loads(args.manifest.read_text("utf-8"))
            signed = sign_manifest(manifest, args.key, args.key_id)
            content = json.dumps(signed, indent=2, sort_keys=True) + "\n"
            tmp = args.manifest.with_name(f".{args.manifest.name}.tmp.{id(content)}")
            tmp.write_text(content, "utf-8")
            tmp.replace(args.manifest)
            print(f"signed {args.manifest} with key id {args.key_id}")
        else:
            manifest = json.loads(args.manifest.read_text("utf-8"))
            print(f"verified {args.manifest} with key id {verify_manifest(manifest, args.update_key)}")
        return 0
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"release-signing: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

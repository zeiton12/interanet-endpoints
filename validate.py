#!/usr/bin/env python3
"""Validate a signed endpoint manifest. Public material only; no secrets.

Usage: python validate.py [manifest.json] [public-key-hex-file]
Exit: 0 valid, 1 invalid.
"""
import json
import sys

MAX_SIZE = 64 * 1024
MAX_VALIDITY_S = 90 * 86400
REQUIRED = {"api": ["https"], "health": ["https"], "download": ["https"], "livekit": ["wss"]}


def main(manifest_path="manifest.json", key_path="keys/test-online.pub"):
    raw = open(manifest_path, "rb").read()
    if len(raw) > MAX_SIZE:
        print("INVALID: manifest too large")
        return 1
    manifest = json.loads(raw)
    trust = manifest.get("trust", {})
    for field in ("schema", "version", "issued_at", "expires_at", "key_id"):
        if field not in trust:
            print(f"INVALID: trust.{field} missing")
            return 1
    if trust["schema"] != 2:
        print("INVALID: unsupported schema")
        return 1
    endpoints = manifest.get("endpoints", {})
    for role, schemes in REQUIRED.items():
        url = endpoints.get(role)
        if not url:
            print(f"INVALID: role {role} missing")
            return 1
        if not any(url.startswith(s + "://") for s in schemes):
            print(f"INVALID: role {role} bad scheme")
            return 1
    media = endpoints.get("media", {})
    for u in media.get("stun", []):
        if not u.startswith("stun:"):
            print("INVALID: bad stun url")
            return 1
    for u in media.get("turn", []):
        if not (u.startswith("turn:") or u.startswith("turns:")):
            print("INVALID: bad turn url")
            return 1
    # Signature verification uses the shared Ed25519 implementation of the publishing tool.
    try:
        sys.path.insert(0, ".")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        import base64, hashlib
    except ImportError:
        # Fail closed: an unverified manifest is never reported as valid.
        print("UNVERIFIED: cryptography not installed; signature was NOT checked")
        return 2
    body = {"trust": trust, "endpoints": endpoints}
    data = b"InTeraNet-Endpoints-v2\n" + _jcs(body).encode("utf-8")
    pub = bytes.fromhex(open(key_path).read().strip())
    sigs = [s for s in manifest.get("signatures", []) if s.get("key_id") == trust["key_id"]]
    ok = False
    for s in sigs:
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(base64.b64decode(s["sig"]), data)
            ok = True
        except Exception:
            pass
    if not ok:
        print("INVALID: signature")
        return 1
    print(f"VALID: version {trust['version']}, expires {trust['expires_at']}")
    return 0


def _jcs(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(_jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(f"{json.dumps(k, ensure_ascii=False)}:{_jcs(x)}" for k, x in items) + "}"
    raise ValueError("unsupported type")


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))

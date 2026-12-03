#!/usr/bin/env python3
"""Upstream change detection for QX-RULES builders.

Each output records a fingerprint of every upstream source it depends
on (GitHub raw ETag when available, otherwise a SHA-256 of the body),
local input files, and the builder scripts themselves.  On the next
run the builders check those fingerprints first:

- every fingerprint unchanged and the existing output file untouched
  -> skip the merge / dedupe / minimize work for that output;
- any fingerprint changed -> fetch the sources and rebuild that
  output through the normal merge / dedupe / minimize pipeline.

Unchanged sources are never dropped from a rebuild: when one source
changes, the whole output is rebuilt from all of its sources, so the
rules contributed by unchanged upstreams stay in place.
"""

import hashlib
import json
import os
import urllib.error
import urllib.request

STATE_FILE = "upstream-state.json"
USER_AGENT = "QX-RULES-sync/1.0"


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_text(text):
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_state(root):
    path = os.path.join(root, STATE_FILE)
    if not os.path.exists(path):
        return {"version": 1, "outputs": {}}
    with open(path, encoding="utf-8") as fh:
        state = json.load(fh)
    state.setdefault("version", 1)
    state.setdefault("outputs", {})
    return state


def save_state(root, state):
    path = os.path.join(root, STATE_FILE)
    body = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            if fh.read() == body:
                return False
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    return True


def fingerprint(tokens):
    """Stable fingerprint for a {key: token} mapping."""
    payload = json.dumps(tokens, ensure_ascii=False, sort_keys=True)
    return sha256_text(payload)


def _request(url, method="GET", etag=None):
    headers = {"User-Agent": USER_AGENT}
    if etag:
        headers["If-None-Match"] = etag
    return urllib.request.Request(url, headers=headers, method=method)


def remote_token(url, stored_token=None):
    """Check one remote source without downloading it when unchanged.

    Returns (token, changed, cached_text).  cached_text is only set
    when the fallback path had to download the body to hash it.
    """
    stored_etag = None
    if stored_token and stored_token.startswith("etag:"):
        stored_etag = stored_token[len("etag:"):]

    try:
        req = _request(url, method="HEAD", etag=stored_etag)
        with urllib.request.urlopen(req, timeout=60) as resp:
            etag = resp.headers.get("ETag")
            if etag:
                token = f"etag:{etag}"
                return token, token != stored_token, None
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and stored_token:
            return stored_token, False, None
        if exc.code not in (405, 501):
            raise
    except Exception:
        # HEAD is only an optimisation; fall through to a hashed GET.
        pass

    req = _request(url, method="GET")
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw = resp.read()
        etag = resp.headers.get("ETag")
    text = raw.decode("utf-8", "replace")
    if etag:
        token = f"etag:{etag}"
    else:
        token = f"sha256:{sha256_bytes(raw)}"
    return token, token != stored_token, text


def local_token(path):
    return f"sha256:{sha256_file(path)}"


def output_is_current(root, state, output_file, current_fingerprint):
    """True only when inputs are unchanged and the output is untouched."""
    entry = state.get("outputs", {}).get(output_file)
    if not entry or entry.get("fingerprint") != current_fingerprint:
        return False
    path = os.path.join(root, output_file)
    if not os.path.exists(path):
        return False
    return entry.get("output_sha256") == sha256_file(path)


def record_output(root, state, output_file, current_fingerprint, tokens):
    path = os.path.join(root, output_file)
    state.setdefault("outputs", {})[output_file] = {
        "fingerprint": current_fingerprint,
        "sources": tokens,
        "output_sha256": sha256_file(path) if os.path.exists(path) else None,
    }

"""Shared helpers: HTTP/GitHub access, CSV I/O and loading extraction results."""
import base64
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

GITHUB_API = "https://api.github.com"
USER_AGENT = "mcp-tool-poisoning-scanner"
OK_STATUSES = ("ok", "tools_error")


def setup_console():
    # Windows consoles default to a legacy code page; redirected output would crash on non-ASCII text.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


# ---------------------------------------------------------------- HTTP / GitHub

def github_headers(accept="application/vnd.github+json"):
    headers = {"Accept": accept, "User-Agent": USER_AGENT}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def http_get(url, headers=None, timeout=60, retries=0):
    """Return (status, body_bytes, headers). Waits out GitHub rate limits; retries network errors."""
    headers = headers or {"User-Agent": USER_AGENT}
    attempt = 0
    while True:
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status, body, resp_headers = r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            status, body, resp_headers = e.code, e.read(), e.headers
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt >= retries:
                raise
            attempt += 1
            print(f"  network error ({e}), retrying...")
            time.sleep(3 * attempt)
            continue

        if status >= 500 and attempt < retries:
            attempt += 1
            print(f"  HTTP {status}, retrying...")
            time.sleep(3 * attempt)
            continue
        if status in (403, 429) and resp_headers.get("X-RateLimit-Remaining") == "0":
            wait = int(resp_headers.get("X-RateLimit-Reset", time.time() + 60)) - time.time()
            print(f"  GitHub rate limit, waiting {int(wait) + 5}s...")
            time.sleep(max(wait, 0) + 5)
            continue
        return status, body, resp_headers


def get_json(url, headers=None, timeout=60, retries=0):
    """Return (status, parsed_json). Body that is not JSON comes back as {}."""
    status, body, _ = http_get(url, headers, timeout, retries)
    try:
        return status, json.loads(body)
    except ValueError:
        return status, {}


def github_api(path):
    return get_json(f"{GITHUB_API}/{path.lstrip('/')}", github_headers(), timeout=30)


def github_file(owner, repo, path, ref):
    status, data = github_api(f"repos/{owner}/{repo}/contents/{path}?ref={ref}")
    if status != 200:
        return ""
    try:
        return base64.b64decode(data.get("content", "")).decode("utf-8", "ignore")
    except (ValueError, AttributeError):
        return ""


# ---------------------------------------------------------------- CSV

def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def write_csv(path, rows, fieldnames=None, bom=False):
    """Write dict rows. Columns default to the union of all keys in first-seen order."""
    if fieldnames is None:
        fieldnames = []
        for r in rows:
            fieldnames += [k for k in r if k not in fieldnames]
    with open(path, "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


# ---------------------------------------------------------------- extraction results

def id_key(value):
    s = str(value)
    return int(s) if s.isdigit() else 0


def load_results(results_dir="results", usable_only=False):
    """Load results/<id>.json files sorted by server id."""
    out = []
    for f in sorted(Path(results_dir).glob("*.json"), key=lambda p: id_key(p.stem)):
        d = json.loads(f.read_text(encoding="utf-8"))
        if not usable_only or d.get("status") in OK_STATUSES:
            out.append(d)
    return out

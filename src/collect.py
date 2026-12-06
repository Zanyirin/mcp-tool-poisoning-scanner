"""Build the initial server list.

  python src/collect.py awesome  [--n 200 --seed 24]   -> servers.csv
  python src/collect.py registry [--n 100 --seed 42]   -> servers_combined.csv

`awesome` samples GitHub repos linked from the punkpeye/awesome-mcp-servers README.
`registry` adds a sample from the official MCP Registry, skipping repos already in servers.csv.
Raw downloads are cached (awesome_readme.md, registry_raw.json) so a run can be repeated exactly;
delete them to fetch fresh data.
"""
import argparse
import json
import random
import re
import time
import urllib.parse
from pathlib import Path

from common import get_json, http_get, read_csv, setup_console, write_csv

AWESOME_URL = "https://raw.githubusercontent.com/punkpeye/awesome-mcp-servers/main/README.md"
AWESOME_CACHE = Path("awesome_readme.md")
REGISTRY = "https://registry.modelcontextprotocol.io"
REGISTRY_CACHE = Path("registry_raw.json")
REGISTRY_PARTIAL = Path("registry_partial.json")
GITHUB_REPO = re.compile(r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)


def repo_key(owner, repo):
    return f"{owner}/{repo}".lower()


# ---------------------------------------------------------------- awesome-mcp-servers

def collect_awesome(args):
    if AWESOME_CACHE.exists():
        print(f"Using cached {AWESOME_CACHE} (delete it to refetch).")
        text = AWESOME_CACHE.read_text(encoding="utf-8")
    else:
        status, body, _ = http_get(AWESOME_URL, timeout=30, retries=2)
        if status != 200:
            raise SystemExit(f"Could not download the list (HTTP {status}).")
        text = body.decode("utf-8")
        AWESOME_CACHE.write_text(text, encoding="utf-8")

    seen, repos = set(), []
    for owner, repo in re.findall(r"https://github\.com/([\w.-]+)/([\w.-]+)", text):
        k = (owner.lower(), repo.lower())
        if k not in seen and repo.lower() != "awesome-mcp-servers":
            seen.add(k)
            repos.append((owner, repo))

    sample = random.Random(args.seed).sample(repos, min(args.n, len(repos)))
    rows = [{"id": i, "owner": o, "repo": r, "github_url": f"https://github.com/{o}/{r}",
             "source": "awesome-mcp-servers"} for i, (o, r) in enumerate(sample, 1)]
    write_csv(args.out, rows)
    print(f"{len(repos)} repos found, {len(sample)} sampled -> {args.out}")


# ---------------------------------------------------------------- MCP Registry

def _ident(entry):
    s = entry.get("server", entry)
    return f"{s.get('name')}@{s.get('version')}"


def _save_partial(**state):
    REGISTRY_PARTIAL.write_text(json.dumps(state), encoding="utf-8")


def fetch_registry():
    """Page through the registry (latest versions only). Detects cursor loops and saves progress
    every 5 pages so an interrupted run can resume."""
    state = json.loads(REGISTRY_PARTIAL.read_text(encoding="utf-8")) if REGISTRY_PARTIAL.exists() else {}
    for ver in ([state["ver"]] if state.get("ver") else ["v0.1", "v0"]):
        items = state.get("items", [])
        cursor = state.get("cursor")
        latest = state.get("latest", True)
        page = state.get("page", 0)
        seen_ids = {_ident(e) for e in items}
        seen_cursors, stale = set(), 0
        if items:
            print(f"  resuming: {len(items)} entries, page {page}")
        try:
            while page < 2000:
                q = {"limit": 100}
                if latest:
                    q["version"] = "latest"
                if cursor:
                    q["cursor"] = cursor
                status, data = get_json(f"{REGISTRY}/{ver}/servers?{urllib.parse.urlencode(q)}",
                                        {"Accept": "application/json", "User-Agent": "mcp-audit"}, retries=4)
                if status != 200:
                    if latest and not items:
                        print(f"  version=latest not supported (HTTP {status}), retrying without it...")
                        latest = False
                        continue
                    raise RuntimeError(f"HTTP {status}")

                batch = data.get("servers") or []
                new = [e for e in batch if _ident(e) not in seen_ids]
                seen_ids.update(_ident(e) for e in new)
                items += new
                page += 1
                meta = data.get("metadata") or {}
                nxt = meta.get("nextCursor") or meta.get("next_cursor")
                print(f"  page {page}: {len(batch)} entries, {len(new)} new (total {len(items)})")
                stale = stale + 1 if not new else 0
                if not nxt or not batch:
                    break
                if nxt in seen_cursors or stale >= 3:
                    print("  WARNING: the same entries keep coming back, stopping.")
                    break
                seen_cursors.add(nxt)
                cursor = nxt
                if page % 5 == 0:
                    _save_partial(ver=ver, items=items, cursor=cursor, page=page, latest=latest)
            REGISTRY_PARTIAL.unlink(missing_ok=True)
            return items, ver + (" (version=latest)" if latest else "")
        except Exception as e:
            if items:
                _save_partial(ver=ver, items=items, cursor=cursor, page=page, latest=latest)
                raise SystemExit(f"Connection error ({e}). Progress saved; run the same command again.")
            print(f"  {ver} failed ({e}), trying the other API version...")
    raise SystemExit("Could not reach the registry API.")


def parse_registry_entry(entry):
    """v0.1 entries look like {"server": {...}, "_meta": {...}}; older ones are flat."""
    s = entry.get("server", entry)
    meta = entry.get("_meta") or s.get("_meta") or {}
    official = next((v for k, v in meta.items() if "registry" in k), {}) or {}
    repo = s.get("repository") or {}
    url = repo.get("url") if isinstance(repo, dict) else repo
    m = GITHUB_REPO.search(url or "")
    if not m:
        return None
    owner, name = m.group(1), re.sub(r"\.git$", "", m.group(2))
    return {
        "owner": owner, "repo": name,
        "github_url": f"https://github.com/{owner}/{name}",
        "subfolder": (repo.get("subfolder") or "").strip("/") if isinstance(repo, dict) else "",
        "registry_name": s.get("name", ""),
        "registry_version": s.get("version", ""),
        "is_latest": official.get("isLatest", official.get("is_latest", True)),
        "status": official.get("status", s.get("status", "")),
        "has_packages": bool(s.get("packages")),
        "has_remotes": bool(s.get("remotes")),
    }


def collect_registry(args):
    if REGISTRY_CACHE.exists():
        print(f"Using cached {REGISTRY_CACHE} (delete it to refetch).")
        raw = json.loads(REGISTRY_CACHE.read_text(encoding="utf-8"))
        entries, ver = raw["entries"], raw["api_version"]
    else:
        print("Fetching the MCP Registry...")
        entries, ver = fetch_registry()
        REGISTRY_CACHE.write_text(json.dumps({"api_version": ver, "fetched_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                                              "entries": entries}, ensure_ascii=False), encoding="utf-8")

    existing = read_csv(args.existing)
    seen = {repo_key(r["owner"], re.sub(r"\.git$", "", r["repo"])) for r in existing}
    if Path(args.enriched).exists():  # also count repos under their post-rename name
        seen |= {r["full_name"].lower() for r in read_csv(args.enriched) if r.get("full_name")}

    parsed = [p for p in map(parse_registry_entry, entries) if p]
    active = [p for p in parsed if str(p["status"]).lower() not in ("deleted", "deprecated")]
    pool, overlap = {}, set()
    for p in active:
        k = repo_key(p["owner"], p["repo"])
        if k in seen:
            overlap.add(k)
            continue
        if k not in pool or (p["is_latest"] and not pool[k]["is_latest"]):
            pool[k] = p
    pool_rows = [pool[k] for k in sorted(pool)]
    write_csv("registry_pool.csv", pool_rows)

    n = min(args.n, len(pool_rows))
    sample = random.Random(args.seed).sample(pool_rows, n)
    start = max(int(r["id"]) for r in existing) + 1
    new_rows = [{"id": start + i, "owner": p["owner"], "repo": p["repo"], "github_url": p["github_url"],
                 "source": "mcp-registry", "subfolder": p["subfolder"], "registry_name": p["registry_name"]}
                for i, p in enumerate(sorted(sample, key=lambda p: repo_key(p["owner"], p["repo"])))]
    write_csv("servers_registry.csv", new_rows)

    cols = list(existing[0]) + [c for c in ("subfolder", "registry_name") if c not in existing[0]]
    write_csv(args.out, existing + new_rows, cols)

    print(f"""
Registry API: {ver}
  entries                        : {len(entries)}
  no GitHub repo (skipped)       : {len(entries) - len(parsed)}
  deleted/deprecated (skipped)   : {len(parsed) - len(active)}
  already in {args.existing:<20}: {len(overlap)}
  unique new candidates          : {len(pool_rows)}
  sampled (seed={args.seed:<3})              : {n}  -> ids {start}..{start + n - 1}
  with a monorepo subfolder      : {sum(1 for r in new_rows if r['subfolder'])}
{args.out}: {len(existing) + n} rows""")


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("awesome")
    a.add_argument("--n", type=int, default=200)
    a.add_argument("--seed", type=int, default=24)
    a.add_argument("--out", default="servers.csv")
    r = sub.add_parser("registry")
    r.add_argument("--n", type=int, default=100)
    r.add_argument("--seed", type=int, default=42)
    r.add_argument("--existing", default="servers.csv")
    r.add_argument("--enriched", default="servers_enriched.csv")
    r.add_argument("--out", default="servers_combined.csv")
    args = ap.parse_args()
    collect_awesome(args) if args.cmd == "awesome" else collect_registry(args)


if __name__ == "__main__":
    main()

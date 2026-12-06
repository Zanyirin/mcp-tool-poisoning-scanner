"""Add GitHub metadata to each server and give it an automatic triage status.

  python src/enrich.py [servers_combined.csv]   -> servers_enriched.csv

For every repo: resolve renames, pin the default-branch commit, list manifests (ecosystem) and look
for MCP SDK markers. Set GITHUB_TOKEN to avoid the 60 requests/hour anonymous limit.
Responses are cached in gh_cache.json, so an interrupted run continues where it stopped.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

from common import github_api, github_file, read_csv, setup_console, write_csv

CACHE = Path("gh_cache.json")
MANIFESTS = {
    "package.json": "npm", "pyproject.toml": "python", "requirements.txt": "python",
    "setup.py": "python", "go.mod": "go", "Cargo.toml": "rust",
    "pom.xml": "java", "build.gradle": "java",
}
SDK_MARKERS = [
    "@modelcontextprotocol/sdk", "fastmcp", "modelcontextprotocol", "mcp-go",
    "mark3labs/mcp-go", "rmcp", "mcp[cli]", '"mcp"', "mcp>=", "mcp==", "mcp =",
]


def enrich(owner, repo):
    status, j = github_api(f"repos/{owner}/{repo}")
    out = {"status_code": status}
    if status != 200:
        return out
    out.update(
        full_name=j["full_name"],  # differs from owner/repo if the repo was renamed or moved
        archived=j["archived"], is_fork=j["fork"],
        parent=(j.get("parent") or {}).get("full_name"),
        stars=j["stargazers_count"], language=j["language"],
        pushed_at=j["pushed_at"], created_at=j["created_at"],
        default_branch=j["default_branch"], size_kb=j["size"],
        license=(j.get("license") or {}).get("spdx_id"),
    )
    owner, repo = j["full_name"].split("/")
    status, c = github_api(f"repos/{owner}/{repo}/commits/{j['default_branch']}")
    if status != 200:
        return out
    sha = out["pinned_sha"] = c["sha"]

    status, tree = github_api(f"repos/{owner}/{repo}/git/trees/{sha}?recursive=1")
    paths = [x["path"] for x in tree.get("tree", [])] if status == 200 else []
    out["file_count"] = len(paths)
    out["tree_truncated"] = tree.get("truncated", False) if status == 200 else None

    found, ecos = [], set()
    for p in paths:
        name = p.split("/")[-1]
        if p.count("/") > 2 or "node_modules" in p or "/test" in p.lower():
            continue
        if name in MANIFESTS:
            found.append(p)
            ecos.add(MANIFESTS[name])
        elif name.endswith(".csproj"):
            found.append(p)
            ecos.add("dotnet")
    out["ecosystems"] = ",".join(sorted(ecos)) or "unknown"
    out["manifests"] = ";".join(found[:10])
    out["has_dockerfile"] = any(p.split("/")[-1].lower() == "dockerfile" for p in paths)
    out["has_env_example"] = any(".env.example" in p or ".env.sample" in p for p in paths)
    out["has_smithery"] = any(p.split("/")[-1] == "smithery.yaml" for p in paths)

    markers = set()
    for p in found[:6]:
        text = github_file(owner, repo, p, sha).lower()
        markers.update(m for m in SDK_MARKERS if m.lower() in text)
    out["mcp_sdk_markers"] = ";".join(sorted(markers))
    return out


def triage(row):
    if row.get("status_code") != 200:
        return "unavailable"
    if row.get("archived"):
        return "archived"
    if not row.get("pinned_sha"):
        return "unavailable"
    if (row.get("file_count") or 0) < 3:
        return "stub_or_empty"
    if not row.get("mcp_sdk_markers"):
        return "manual_check"  # custom implementation, remote-only, or not an MCP server
    return "candidate"


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", nargs="?", default="servers_combined.csv")
    ap.add_argument("--out", default="servers_enriched.csv")
    args = ap.parse_args()

    rows = read_csv(args.csv)
    for row in rows:
        row["repo"] = row["repo"].strip().removesuffix(".git").rstrip("/")
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}

    for i, row in enumerate(rows, 1):
        key = f"{row['owner']}/{row['repo']}"
        if key in cache:
            continue
        print(f"[{i}/{len(rows)}] {key}")
        try:
            cache[key] = enrich(row["owner"], row["repo"])
        except Exception as e:
            cache[key] = {"status_code": None, "error": str(e)}
        CACHE.write_text(json.dumps(cache, indent=1))

    out = []
    for row in rows:
        merged = {**row, **cache.get(f"{row['owner']}/{row['repo']}", {})}
        merged["triage"] = triage(merged)
        out.append(merged)

    # rows that point to the same repo after a rename, and forks whose parent is also in the list
    names = Counter((r.get("full_name") or "").lower() for r in out if r.get("full_name"))
    for r in out:
        n = (r.get("full_name") or "").lower()
        r["dup_after_redirect"] = bool(n) and names[n] > 1
        r["parent_in_list"] = (r.get("parent") or "").lower() in names
    write_csv(args.out, out)

    print("\nTriage:")
    for k, v in Counter(r["triage"] for r in out).most_common():
        print(f"  {k:15} {v}")
    print("\nEcosystems:")
    for k, v in Counter(r.get("ecosystems") or "-" for r in out).most_common():
        print(f"  {k:15} {v}")
    print(f"\nforks: {sum(bool(r.get('is_fork')) for r in out)}, "
          f"duplicates after rename: {sum(r['dup_after_redirect'] for r in out)}, "
          f"forks with parent in list: {sum(r['parent_in_list'] for r in out)}")
    print(f"-> {args.out}")


if __name__ == "__main__":
    main()

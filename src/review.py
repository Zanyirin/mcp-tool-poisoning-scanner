"""Turn triage results and manual decisions into the final server list.

  python src/review.py apply     servers_enriched.csv + review_decisions.csv -> servers_final.csv
  python src/review.py suggest   inspect 'pending' repos on GitHub           -> pending_triage.csv

Automatic rule: 'candidate' -> keep, 'manual_check' -> pending, everything else -> exclude.
A row in review_decisions.csv (id, decision, exclude_reason, review_note) overrides it.
`suggest` proposes keep / remote / no_source / not_a_server / ? for each pending repo; copy the ones
you agree with into review_decisions.csv and run `apply` again.
"""
import argparse
import os
import re
from collections import Counter
from pathlib import Path

from common import github_api, github_file, read_csv, setup_console, write_csv

CODE_EXT = {".ts", ".js", ".mjs", ".cjs", ".py", ".go", ".rs", ".java", ".kt", ".cs", ".rb", ".php"}
SKIP_DIRS = re.compile(r"(^|/)(node_modules|dist|build|vendor|test|tests|examples?|docs?|\.github)/", re.I)
MCP_CODE = re.compile(
    r"@modelcontextprotocol/|McpServer|FastMCP|from mcp|import mcp|mcp\.server|mcp-go|rmcp|"
    r"ListToolsRequestSchema|registerTool|server\.tool\(|@mcp\.tool|\"tools/list\"|'tools/list'|"
    r"modelcontextprotocol/go-sdk|io\.modelcontextprotocol", re.I)
REMOTE_HINT = re.compile(r"streamable http|\"url\"\s*:\s*\"https?://|/mcp\b|remote mcp|hosted", re.I)


# ---------------------------------------------------------------- apply

def apply(args):
    rows = read_csv(args.enriched)
    decisions = {r["id"]: r for r in read_csv(args.decisions)} if Path(args.decisions).exists() else {}

    for r in rows:
        d = decisions.get(r["id"])
        if d:
            r["final_status"], r["exclude_reason"], r["review_note"] = \
                d["decision"], d.get("exclude_reason", ""), d.get("review_note", "")
        elif r["triage"] == "candidate":
            r["final_status"], r["exclude_reason"], r["review_note"] = "keep", "", ""
        elif r["triage"] == "manual_check":
            r["final_status"], r["exclude_reason"], r["review_note"] = "pending", "", "awaiting manual review"
        else:
            r["final_status"], r["exclude_reason"], r["review_note"] = "exclude", r["triage"], ""
    write_csv(args.out, rows)

    keep = [r for r in rows if r["final_status"] == "keep"]
    pending = [r for r in rows if r["final_status"] == "pending"]
    print(f"total: {len(rows)}  |  keep: {len(keep)}  |  exclude: {len(rows) - len(keep) - len(pending)}"
          f"  |  pending: {len(pending)}\n")
    if "source" in rows[0]:
        print("keep by source:")
        for k, v in Counter(r["source"] for r in keep).most_common():
            print(f"  {k:18} {v}")
    print("\nexclude reasons:")
    for k, v in Counter(r["exclude_reason"].split(":")[0] for r in rows
                        if r["final_status"] == "exclude").most_common():
        print(f"  {k:18} {v}")
    print("\nkeep ecosystems:")
    for k, v in Counter(r.get("ecosystems") or "-" for r in keep).most_common():
        print(f"  {k:18} {v}")
    flagged = [r for r in keep if re.search(r"\bcheck\b|kontrol et", r["review_note"], re.I)]
    if flagged:
        print("\nkept, but marked for a check in review_note:")
        for r in flagged:
            print(f"  {r['id']:>4}  {r['owner']}/{r['repo']}: {r['review_note']}")
    if pending:
        print("\nawaiting manual review (add to review_decisions.csv, or run `review.py suggest`):")
        for r in pending:
            print(f"  {r['id']:>4}  {r['owner']}/{r['repo']}  {r['github_url']}")
    print(f"\n-> {args.out}")


# ---------------------------------------------------------------- suggest

def suggest_one(row):
    owner, repo = (row.get("full_name") or f"{row['owner']}/{row['repo']}").split("/")
    sha = row.get("pinned_sha") or "HEAD"
    status, tree = github_api(f"repos/{owner}/{repo}/git/trees/{sha}?recursive=1")
    if status != 200:
        return "?", "could not read the file tree", f"HTTP {status}"

    paths = [t["path"] for t in tree.get("tree", []) if t["type"] == "blob"]
    code = [p for p in paths if os.path.splitext(p)[1].lower() in CODE_EXT and not SKIP_DIRS.search("/" + p)]
    skills = [p for p in paths if p.split("/")[-1] == "SKILL.md"]
    top = sorted({p.split("/")[0] for p in paths})[:12]
    evidence = f"{len(paths)} files, {len(code)} code; top level: {', '.join(top)}"

    server_json = github_file(owner, repo, "server.json", sha) if "server.json" in paths else ""
    readme_path = next((p for p in paths if p.lower() == "readme.md"), None)
    readme = github_file(owner, repo, readme_path, sha) if readme_path else ""
    has_remotes = '"remotes"' in server_json
    has_packages = '"packages"' in server_json and not re.search(r'"packages"\s*:\s*\[\s*\]', server_json)

    if not code:
        if skills:
            return "not_a_server", "skill files only", f"{evidence}; {len(skills)} SKILL.md"
        if has_remotes or REMOTE_HINT.search(readme):
            return "remote", "no code, points to a hosted server", evidence
        return "no_source", "no code", evidence

    def likely_entry_first(p):
        n = p.lower()
        return (0 if re.search(r"mcp|server", n) else 1 if re.search(r"index|main|app|cli", n) else 2, p.count("/"))

    hits = []
    for p in sorted(code, key=likely_entry_first)[:12]:
        if MCP_CODE.search(github_file(owner, repo, p, sha)):
            hits.append(p)
            if len(hits) >= 2:
                break
    if hits:
        return "keep", "MCP server code found", f"{evidence}; MCP: {', '.join(hits)}"
    if skills and len(skills) >= len(code):
        return "not_a_server", "skill package, no MCP server code", evidence
    if has_remotes and not has_packages:
        return "remote", "code is not an MCP server, hosted server only", evidence
    return "?", "code found but no MCP usage", evidence


def suggest(args):
    rows = [r for r in read_csv(args.final) if r.get("final_status") == "pending"]
    out = []
    for i, r in enumerate(rows, 1):
        decision, reason, evidence = suggest_one(r)
        out.append({"id": r["id"], "repo": f"{r['owner']}/{r['repo']}", "suggestion": decision,
                    "reason": reason, "evidence": evidence, "url": r["github_url"]})
        print(f"[{i}/{len(rows)}] {r['id']:>4} {r['owner']}/{r['repo']:40} -> {decision:13} {reason}")
    if out:
        write_csv(args.out, out)
    print(f"\n-> {args.out}")


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("apply")
    a.add_argument("--enriched", default="servers_enriched.csv")
    a.add_argument("--decisions", default="review_decisions.csv")
    a.add_argument("--out", default="servers_final.csv")
    s = sub.add_parser("suggest")
    s.add_argument("--final", default="servers_final.csv")
    s.add_argument("--out", default="pending_triage.csv")
    args = ap.parse_args()
    apply(args) if args.cmd == "apply" else suggest(args)


if __name__ == "__main__":
    main()

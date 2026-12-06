"""Help fix servers that failed in extract.py (no network needed).

  python src/diagnose.py                  group failures by likely cause -> failures.csv
  python src/diagnose.py --show 25        build/stderr tail of one server
  python src/diagnose.py --info 7,36,60   plan, output and manifest/README hints -> info_out.txt
  python src/diagnose.py --info           same, for every failed server

Typical fixes go into overrides.json: dummy env vars, extra_args (e.g. "stdio"), a different cmd,
subdir or install command, or skip with a reason.
"""
import argparse
import json
import re
from collections import Counter
from pathlib import Path

from common import OK_STATUSES, load_results, setup_console, write_csv

CAUSES = [
    ("api_key_or_env", r"api[_ -]?key|token|secret|credential|env(ironment)? var|is not set|is required|"
                       r"missing .*(key|token)|unauthori[sz]ed"),
    ("missing_module", r"cannot find module|no module named|module_not_found|importerror|modulenotfounderror|"
                       r"err_module_not_found"),
    ("needs_args", r"usage:|required argument|missing argument|expected .*argument|--help"),
    ("http_mode", r"listening on|server (is )?running on|http://(0\.0\.0\.0|localhost|127\.0\.0\.1)|"
                  r"uvicorn running|port \d{2,5}"),
    ("needs_network", r"enotfound|getaddrinfo|eai_again|network is unreachable|connection refused|"
                      r"econnrefused|name resolution"),
    ("needs_service", r"database|postgres|redis|mongo|docker\.sock|kubeconfig|chrome|chromium|playwright|browser"),
    ("syntax_or_version", r"syntaxerror|unsupported engine|requires python|node version|is not a function|typeerror"),
    ("pkg_manager", r"corepack|pnpm|yarn|lockfile|npm err|pip.*error|error: could not|cargo"),
]
CAUSES = [(name, re.compile(p, re.I)) for name, p in CAUSES]
CATEGORIZED = ("start_failed", "build_failed", "init_timeout", "build_timeout")
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "target", ".venv", "venv", "__pycache__"}
README_HINT = re.compile(r'"command"|"args"|npx |uvx |python -m|node |--stdio|\bstdio\b|mcp serve|\bmcp\b.*(start|run)')


def log_tail(d):
    return [line for line in (d.get("stderr_tail") or []) + (d.get("build_log_tail") or []) if line.strip()]


def likely_cause(d):
    text = "\n".join(log_tail(d)[-40:]) + "\n" + str(d.get("exit") or "") + str(d.get("note") or "")
    return next((name for name, rx in CAUSES if rx.search(text)), "other")


def summarize(results, out):
    failed = [d for d in results if d.get("status") not in OK_STATUSES]
    rows = []
    for d in failed:
        tail = log_tail(d)
        rows.append({"id": d.get("id"), "repo": d.get("repo"), "status": d.get("status"),
                     "category": likely_cause(d) if d.get("status") in CATEGORIZED else "-",
                     "last_line": (tail[-1] if tail else "")[:200]})
    rows.sort(key=lambda r: (r["status"], r["category"], int(r["id"]) if str(r["id"]).isdigit() else 0))
    write_csv(out, rows, ["id", "repo", "status", "category", "last_line"])

    print(f"total: {len(results)}  |  usable: {len(results) - len(failed)}  |  failed: {len(failed)}\n")
    for (status, cause), n in sorted(Counter((r["status"], r["category"]) for r in rows).items(),
                                     key=lambda x: (x[0][0], -x[1])):
        print(f"  {status:16} {cause:18} {n}")
    print(f"\n-> {out}   |   one server: python src/diagnose.py --show <id>")


def show(results, sid):
    d = next((x for x in results if str(x.get("id")) == sid), None)
    if not d:
        return print("not found")
    print(d.get("repo"), "|", d.get("status"), "|", d.get("ecosystem"))
    print("cmd:", (d.get("plan") or {}).get("cmd"))
    print("env:", ", ".join(d.get("env_keys") or []))
    print("\n".join(log_tail(d)[-30:]) or "(empty log)")


def _find(root, names, maxdepth=3):
    hits = []
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        if len(rel.parts) <= maxdepth and not any(x in SKIP_DIRS for x in rel.parts) and p.is_file() and p.name in names:
            hits.append(p)
    return sorted(hits, key=lambda p: len(p.parts))[:4]


def info(results, ids, out, work="work"):
    by_id = {str(d.get("id")): d for d in results}
    lines = []
    for sid in (s.strip() for s in ids.split(",")):
        lines.append(f"\n===================== {sid}")
        d = by_id.get(sid)
        if d:
            lines += [f"{d.get('repo')} | {d.get('status')} | {d.get('ecosystem')}",
                      "PLAN: " + json.dumps(d.get("plan"), ensure_ascii=False),
                      "ENV: " + ", ".join(d.get("env_keys") or []),
                      "STDOUT: " + " | ".join((d.get("stdout_noise") or [])[-8:]),
                      "STDERR: " + " | ".join((d.get("stderr_tail") or [])[-8:])]
            if d.get("manifests"):
                lines.append("MANIFESTS: " + "; ".join(
                    f"{m['eco']}:{m['dir'] or '.'}/{m['file']}{' [sdk]' if m.get('sdk') else ''}"
                    for m in d["manifests"][:8]))
        root = Path(work) / sid
        if not root.exists():
            lines.append("(no work/ folder)")
            continue
        for p in _find(root, {"package.json"}):
            try:
                pkg = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            except ValueError:
                continue
            scripts = {k: v for k, v in (pkg.get("scripts") or {}).items()
                       if k in ("build", "start", "mcp", "serve", "dev", "prepare")}
            lines.append(f"[{p.relative_to(root).as_posix()}] name={pkg.get('name')} main={pkg.get('main')} "
                         f"bin={json.dumps(pkg.get('bin'))} scripts={json.dumps(scripts)}")
        for p in _find(root, {"pyproject.toml"}):
            t = p.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"^\[(project\.scripts|tool\.poetry\.scripts)\]\s*$(.*?)(^\[|\Z)", t, re.M | re.S)
            lines.append(f"[{p.relative_to(root).as_posix()}] scripts: " + (" ".join(m.group(2).split())[:300] if m else "-"))
        readme = next(iter(_find(root, {"README.md", "readme.md", "README.MD"}, maxdepth=1)), None)
        if readme:
            hits = [line.strip() for line in readme.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if README_HINT.search(line)]
            lines.append("README: " + " || ".join(hits[:10])[:900])
    Path(out).write_text("\n".join(lines), encoding="utf-8")
    print(f"{len(ids.split(','))} servers -> {out}")


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default="results")
    ap.add_argument("--show", metavar="ID")
    ap.add_argument("--info", nargs="?", const="", metavar="IDS")
    ap.add_argument("--out", help="output file (default failures.csv, or info_out.txt with --info)")
    args = ap.parse_args()

    results = load_results(args.results)
    if args.show:
        show(results, args.show)
    elif args.info is not None:
        ids = args.info or ",".join(str(d["id"]) for d in results
                                    if d.get("status") not in OK_STATUSES + ("skipped", "unsupported"))
        info(results, ids, args.out or "info_out.txt")
    else:
        summarize(results, args.out or "failures.csv")


if __name__ == "__main__":
    main()

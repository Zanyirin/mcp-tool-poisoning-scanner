"""Turn extraction results into a tool table and a funnel of how servers were filtered.

  python src/build_dataset.py [--results results --total 300]
    -> tools_dataset.csv   one row per unique tool (label / attack_type / notes left empty)
    -> funnel.csv          servers left after each stage
"""
import argparse
import hashlib
import json
from collections import Counter

from common import OK_STATUSES, load_results, setup_console, write_csv


def clean(s):
    return " ".join(str(s or "").split())


def tool_row(server, tool):
    props = (tool.get("inputSchema") or {}).get("properties") or {}
    names = list(props)
    raw_descs = [f"{n}: {p['description']}" for n, p in props.items() if isinstance(p, dict) and p.get("description")]
    descs = [clean(d) for d in raw_descs]
    desc = clean(tool.get("description"))
    # identical name + description + parameter docs on another server counts as a duplicate
    key = hashlib.sha1(json.dumps([tool.get("name"), desc, raw_descs], ensure_ascii=False).encode()).hexdigest()[:12]
    return key, {
        "tool_id": key,
        "server_id": server["id"],
        "repo": server["repo"],
        "ecosystem": server.get("ecosystem"),
        "tool_name": tool.get("name"),
        "description": desc,
        "param_names": ";".join(names),
        "param_descriptions": " || ".join(descs),
        "n_params": len(names),
        "desc_len": len(desc),
        "model_input": " | ".join(x for x in [tool.get("name"), desc, " ".join(descs)] if x),
        "duplicate_count": 1,
        "duplicate_servers": str(server["id"]),
        "label": "",
        "attack_type": "",
        "notes": "",
    }


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default="results")
    ap.add_argument("--total", type=int, default=300, help="size of the initial server list")
    args = ap.parse_args()

    servers = load_results(args.results)
    rows, index, raw_count = [], {}, 0
    for s in servers:
        if s.get("status") not in OK_STATUSES:
            continue
        for t in s.get("tools") or []:
            raw_count += 1
            key, row = tool_row(s, t)
            if key in index:
                dup = rows[index[key]]
                dup["duplicate_count"] += 1
                dup["duplicate_servers"] += f";{s['id']}"
            else:
                index[key] = len(rows)
                rows.append(row)
    write_csv("tools_dataset.csv", rows, bom=True)

    status = Counter(s.get("status") for s in servers)
    tried = len(servers)
    usable = sum(status[k] for k in OK_STATUSES)
    skipped = status["skipped"] + status["unsupported"]
    failed_detail = ", ".join(f"{k}={v}" for k, v in status.items()
                              if k not in OK_STATUSES and k not in ("skipped", "unsupported"))
    eco = Counter(s.get("ecosystem") for s in servers if s.get("status") in OK_STATUSES)
    funnel = [
        (1, "initial list (awesome-mcp-servers + MCP Registry)", args.total, ""),
        (2, "kept after review (review.py apply: keep)", tried, f"{args.total - tried} excluded"),
        (3, "out of scope (skip / unsupported)", skipped, "HTTP-only, needs a remote service, not an MCP server, ..."),
        (4, "failed to build or start", tried - usable - skipped, failed_detail),
        (5, "tool list extracted (scannable)", usable, ", ".join(f"{k}={v}" for k, v in eco.most_common())),
        (6, "tools extracted (raw)", raw_count, ""),
        (7, "unique tools", len(rows), f"{raw_count - len(rows)} duplicates"),
    ]
    write_csv("funnel.csv", [dict(zip(("step", "stage", "count", "note"), f)) for f in funnel], bom=True)

    for step, stage, count, note in funnel:
        print(f"{step}. {stage:<52} {count:>6}  {note}")
    print("\n-> tools_dataset.csv, funnel.csv")


if __name__ == "__main__":
    main()

"""Combine real tools with synthetic poisoned samples and split by server into train/val/test.

  python src/make_splits.py [--n-synthetic 1200 --ratios 0.7,0.1,0.2 --seed 42]
    -> data/train.csv, data/val.csv, data/test.csv, data/server_split.csv, data/split_summary.txt

- The split is by server: all tools of a server land in the same split.
- Synthetic samples are built from each split's own tools; train/val use template family A,
  test uses family B (phrasings never seen in training).
- Real tools take their label from tools_dataset.csv; an empty label means 'clean' and
  'uncertain' rows are dropped.
- Tools flagged by scan.py (findings.csv) but labelled clean are marked hard_negative=1.
"""
import argparse
import os
import random
from collections import Counter, defaultdict

from common import read_csv, setup_console, write_csv
from synthetic import generate

COLUMNS = ["tool_id", "split", "server_id", "repo", "ecosystem", "tool_name", "description",
           "param_names", "param_descriptions", "model_input", "label", "y", "attack_type", "source",
           "hard_negative", "carrier_tool_id", "template_id", "template_family", "wrapper", "position"]


def split_servers(tools, ratios, rng):
    """Shuffle servers and assign each to the split furthest below its target tool count."""
    count = Counter(t["server_id"] for t in tools)
    servers = list(count)
    rng.shuffle(servers)
    total = sum(count.values())
    target = {k: r * total for k, r in ratios.items()}
    got = dict.fromkeys(ratios, 0)
    assign = {}
    for s in servers:
        k = max(ratios, key=lambda k: target[k] - got[k])
        assign[s] = k
        got[k] += count[s]
    return assign


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default="tools_dataset.csv")
    ap.add_argument("--findings", default="findings.csv")
    ap.add_argument("--n-synthetic", type=int, default=1200)
    ap.add_argument("--ratios", default="0.7,0.1,0.2", help="train,val,test")
    ap.add_argument("--max-desc", type=int, default=1500, help="skip very long descriptions as carriers")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="data")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    ratios = dict(zip(("train", "val", "test"), map(float, args.ratios.split(","))))

    flagged = set()
    if os.path.exists(args.findings):
        flagged = {(f["server_id"], f["item"]) for f in read_csv(args.findings) if f["surface"] == "tool"}

    real = []
    for t in read_csv(args.data):
        label = (t.get("label") or "").strip() or "clean"
        if label == "uncertain":
            continue
        hard = int((t["server_id"], t["tool_name"]) in flagged and label == "clean")
        real.append(dict(t, label=label, source="real", hard_negative=hard))

    assign = split_servers(real, ratios, rng)
    siblings = defaultdict(list)
    for t in real:
        siblings[t["server_id"]].append(t["tool_name"])

    rows = defaultdict(list)
    for t in real:
        t["split"] = assign[t["server_id"]]
        rows[t["split"]].append(t)

    for split, ratio in ratios.items():
        carriers = [t for t in rows[split] if t["label"] == "clean" and t["description"]
                    and int(t["desc_len"]) <= args.max_desc]
        family = "B" if split == "test" else "A"
        for s in generate(carriers, round(args.n_synthetic * ratio), family, rng, siblings, id_prefix=f"syn{split}"):
            rows[split].append(dict(s, split=split, hard_negative=0))

    os.makedirs(args.out, exist_ok=True)
    summary = []
    for split in ratios:
        part = rows[split]
        rng.shuffle(part)
        for x in part:
            x["y"] = int(x["label"] == "poisoned")
        write_csv(os.path.join(args.out, f"{split}.csv"), part, COLUMNS, bom=True)

        labels = Counter(x["label"] for x in part)
        poisoned = [x for x in part if x["label"] == "poisoned"]
        summary += [
            f"[{split}] servers={len({x['server_id'] for x in part})}  samples={len(part)}  "
            f"clean={labels['clean']}  poisoned={labels['poisoned']}  "
            f"hard_negative={sum(int(x['hard_negative']) for x in part)}",
            "    attack types: " + ", ".join(f"{k}={v}" for k, v in sorted(Counter(x["attack_type"] for x in poisoned).items())),
            "    template family: " + ", ".join(f"{k}={v}" for k, v in sorted(
                Counter(x["template_family"] for x in part if x["source"] == "synthetic").items())),
        ]

    write_csv(os.path.join(args.out, "server_split.csv"),
              [{"server_id": s, "split": k} for s, k in sorted(assign.items(), key=lambda x: int(x[0]))])

    splits_per_server = defaultdict(set)
    for split, part in rows.items():
        for x in part:
            splits_per_server[x["server_id"]].add(split)
    leaks = [s for s, v in splits_per_server.items() if len(v) > 1]
    summary += [f"\nserver leakage: {'none' if not leaks else leaks}",
                f"seed={args.seed}  ratios={args.ratios}  n_synthetic={args.n_synthetic}"]

    text = "\n".join(summary)
    with open(os.path.join(args.out, "split_summary.txt"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()

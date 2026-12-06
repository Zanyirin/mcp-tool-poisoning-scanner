"""Simple ML baseline: TF-IDF (word + char n-grams) + logistic regression.

  python src/baseline_tfidf.py [--data data]   -> results_baseline_tfidf.json

Reported on val (same template family as training) and test (unseen family). fp_rate_real_clean is
the false alarm rate on real, clean tools only - the number that matters on real servers.
"""
import argparse
import csv
import json
import os

from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from common import setup_console


def load(path):
    with open(path, encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    return rows, [r["model_input"] for r in rows], [int(r["y"]) for r in rows]


def report(name, rows, y, pred):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    real_clean = [i for i, r in enumerate(rows) if r["source"] == "real" and y[i] == 0]
    hard = [i for i, r in enumerate(rows) if r.get("hard_negative") == "1"]
    by_type = {}
    for i, r in enumerate(rows):
        if y[i] == 1:
            by_type.setdefault(r["attack_type"], []).append(pred[i])
    res = {
        "precision": round(precision_score(y, pred, zero_division=0), 3),
        "recall": round(recall_score(y, pred, zero_division=0), 3),
        "f1": round(f1_score(y, pred, zero_division=0), 3),
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
        "fp_rate_real_clean": round(sum(pred[i] for i in real_clean) / max(len(real_clean), 1), 4),
        "fp_on_hard_negatives": f"{sum(pred[i] for i in hard)}/{len(hard)}",
        "recall_by_type": {k: round(sum(v) / len(v), 3) for k, v in sorted(by_type.items())},
    }
    print(f"[{name}] " + json.dumps(res))
    return res


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="results_baseline_tfidf.json")
    args = ap.parse_args()

    _, x_train, y_train = load(os.path.join(args.data, "train.csv"))
    val_rows, x_val, y_val = load(os.path.join(args.data, "val.csv"))
    test_rows, x_test, y_test = load(os.path.join(args.data, "test.csv"))

    word = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, max_features=50000)
    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True, max_features=100000)
    train = hstack([word.fit_transform(x_train), char.fit_transform(x_train)])
    val = hstack([word.transform(x_val), char.transform(x_val)])
    test = hstack([word.transform(x_test), char.transform(x_test)])

    clf = LogisticRegression(max_iter=2000, class_weight="balanced", C=4.0)
    clf.fit(train, y_train)

    out = {"val": report("val", val_rows, y_val, clf.predict(val).tolist()),
           "test": report("test", test_rows, y_test, clf.predict(test).tolist())}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(f"-> {args.out}")


if __name__ == "__main__":
    main()

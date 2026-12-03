"""Low-memory copy of the two big forests.

The pickled Random Forest and Extra Trees need about 6 GB of RAM together. This
converts each one, once, into flat arrays that are memory-mapped from disk, so
predicting only reads the tree nodes it visits. Results match the originals.

    python compact.py              convert both forests (run once, slow)
"""
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "models" / "compact"
FORESTS = ("random_forest", "extra_trees")
FIELDS = {"left": np.int32, "right": np.int32, "feature": np.int16,
          "threshold": np.float64, "value": np.float32}


def folder(name):
    return OUT / name


def is_converted(name):
    return (folder(name) / "meta.json").exists()


def convert(name):
    """Load one pickled forest and write it as flat .npy files."""
    import joblib

    print(f"Converting {name} (one time only, this is slow)...", flush=True)
    forest = joblib.load(ROOT / "models" / f"{name}_targeted_smote.pkl")
    trees = [e.tree_ for e in forest.estimators_]
    counts = [t.node_count for t in trees]
    total, n_classes = sum(counts), forest.n_classes_
    out = folder(name)
    out.mkdir(parents=True, exist_ok=True)
    arrays = {k: np.lib.format.open_memmap(out / f"{k}.npy", "w+", dtype,
                                           (total, n_classes) if k == "value" else (total,))
              for k, dtype in FIELDS.items()}
    roots = np.zeros(len(trees), np.int64)
    start = 0
    for i, t in enumerate(trees):
        end = start + t.node_count
        roots[i] = start
        leaf = t.children_left == -1
        arrays["left"][start:end] = np.where(leaf, -1, t.children_left + start)
        arrays["right"][start:end] = np.where(leaf, -1, t.children_right + start)
        arrays["feature"][start:end] = np.where(leaf, 0, t.feature)
        arrays["threshold"][start:end] = t.threshold
        v = t.value[:, 0, :]
        arrays["value"][start:end] = v / v.sum(axis=1, keepdims=True)
        start = end
    for a in arrays.values():
        a.flush()
    del arrays
    np.save(out / "roots.npy", roots)
    meta = {"columns": list(forest.feature_names_in_), "classes": forest.classes_.tolist(),
            "trees": len(trees), "nodes": total}
    # meta.json last: it marks the conversion as complete
    (out / "meta.json").write_text(json.dumps(meta))
    print(f"  {name}: {len(trees)} trees, {total:,} nodes", flush=True)


class CompactForest:
    """predict_proba of a converted forest, reading the arrays from disk."""

    def __init__(self, name):
        path = folder(name)
        meta = json.loads((path / "meta.json").read_text())
        self.feature_names_in_ = np.array(meta["columns"], dtype=object)
        self.classes_ = np.array(meta["classes"])
        self.roots = np.load(path / "roots.npy")
        for k in FIELDS:
            setattr(self, k, np.load(path / f"{k}.npy", mmap_mode="r"))

    def predict_proba(self, X):
        # scikit-learn compares float32 features against float64 thresholds
        X = np.asarray(X, dtype=np.float32).astype(np.float64)
        rows = np.arange(len(X))[:, None]
        node = np.broadcast_to(self.roots, (len(X), len(self.roots))).copy()
        active = self.left[node] != -1
        while active.any():
            n = node[active]
            r = np.broadcast_to(rows, node.shape)[active]
            go_left = X[r, self.feature[n]] <= self.threshold[n]
            node[active] = np.where(go_left, self.left[n], self.right[n])
            active[active] = self.left[node[active]] != -1
        return self.value[node].mean(axis=1, dtype=np.float64)


if __name__ == "__main__":
    for name in sys.argv[1:] or FORESTS:
        if not is_converted(name):
            convert(name)
        else:
            print(f"{name}: already converted")

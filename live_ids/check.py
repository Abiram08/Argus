"""Is this PC ready?   python check.py          (quick)
                       python check.py --model  (also loads the ensemble and verifies it)"""
import ctypes
import os
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODELS = HERE.parent / "models"
SIZES = {  # bytes; catches half-copied files
    "random_forest_targeted_smote.pkl": 1405873425,
    "extra_trees_targeted_smote.pkl": 3914658977,
    "xgboost_targeted_smote.pkl": 18358162,
    "stacking_meta_learner_targeted_smote.pkl": 6495,
    "label_encoder.pkl": 705,
}
failed = []


def check(ok, text, required=True):
    print(("OK   " if ok else "FAIL " if required else "WARN ") + text)
    if not ok and required:
        failed.append(text)


def ram_gb():
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + \
                   [(n, ctypes.c_ulonglong) for n in ("total", "free", "a", "b", "c", "d", "e")]
    s = Status(length=ctypes.sizeof(Status))
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
    return s.total / 2**30, s.free / 2**30


check(sys.version_info[:2] == (3, 12), f"Python 3.12 (this is {sys.version.split()[0]})")
for line in (HERE / "requirements.txt").read_text().split():
    name, _, wanted = line.partition("==")
    try:
        have = version(name)
        check(have == wanted, f"{name} {have} (wanted {wanted})", required=False)
    except PackageNotFoundError:
        check(False, f"{name} is not installed")
for name, size in SIZES.items():
    path = MODELS / name
    check(path.exists() and path.stat().st_size == size, f"models/{name}")
if os.name == "nt":
    total, free = ram_gb()
    check(total >= 15, f"RAM: {total:.1f} GB total, {free:.1f} GB free (16 GB advised)", required=False)
    check(Path(os.environ["SystemRoot"], "System32", "Npcap").exists(), "Npcap installed (needed for live capture)")

if "--model" in sys.argv and not failed:
    import numpy as np
    import pandas as pd
    from detector import Model

    ref = np.load(HERE / "reference.npz")
    model = Model()
    X = pd.DataFrame(ref["X"], columns=ref["columns"])[model.columns]
    got, want = model.predict_proba(X), model.meta.predict_proba(ref["base"])
    check(np.allclose(got, want, atol=1e-4), f"ensemble matches the notebook on {len(X)} flows")

print("\nReady." if not failed else f"\n{len(failed)} problem(s) to fix.")
sys.exit(bool(failed))

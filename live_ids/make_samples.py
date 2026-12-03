"""Pick recorded test flows for the attack demo: random (fixed seed), NOT filtered by
whether the model gets them right. Run once where the dataset exists."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
D = ROOT / "dataset" / "cleaned"
X = pd.read_parquet(D / "X_test.parquet")
y = pd.read_parquet(D / "y_test.parquet").squeeze().to_numpy()
names = [str(n).replace("�", "-") for n in joblib.load(ROOT / "models" / "label_encoder.pkl").classes_]
pred = joblib.load(ROOT / "models" / "stacking_meta_learner_targeted_smote.pkl").predict(
    np.load(D / "stacking_test_features_targeted_smote.npy"))

rng = np.random.default_rng(42)
samples, right = [], 0
for cls, name in enumerate(names):
    pool = np.flatnonzero(y == cls)
    for i in rng.choice(pool, min(10 if name == "BENIGN" else 3, len(pool)), replace=False):
        samples.append({"actual": name, "features": {k: float(v) for k, v in X.iloc[i].items()}})
        right += pred[i] == cls
        if pred[i] != cls:
            print("notebook model misses:", name, "->", names[pred[i]])
(Path(__file__).parent / "samples.json").write_text(json.dumps(samples))
print(f"{len(samples)} samples; notebook predictions correct on {right}")

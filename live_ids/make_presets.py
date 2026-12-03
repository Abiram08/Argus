"""Pick, per preset, the real test flow closest to its class median that the ensemble gets right."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
D = ROOT / "dataset" / "cleaned"
X = pd.read_parquet(D / "X_test.parquet")
y = pd.read_parquet(D / "y_test.parquet").squeeze().to_numpy()
meta = joblib.load(ROOT / "models" / "stacking_meta_learner_targeted_smote.pkl")
pred = meta.predict(np.load(D / "stacking_test_features_targeted_smote.npy"))
names = list(joblib.load(ROOT / "models" / "label_encoder.pkl").classes_)
scale = X.std().replace(0, 1)

out = {}
for title, cls in [("Benign", "BENIGN"), ("DDoS", "DDoS"), ("PortScan", "PortScan"), ("Botnet", "Bot")]:
    i = names.index(cls)
    median = X[y == i].median()
    rows = X[(y == i) & (pred == i)]
    best = rows.index[((rows - median) / scale).abs().sum(axis=1).to_numpy().argmin()]
    out[title] = {k: float(v) for k, v in X.loc[best].items()}
(Path(__file__).parent / "presets.json").write_text(json.dumps(out, indent=1))
print("wrote", list(out))

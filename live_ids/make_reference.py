"""Save 200 test flows and their notebook probabilities, so another PC can verify
the models without copying the dataset. Run once where the dataset exists."""
from pathlib import Path

import numpy as np
import pandas as pd

D = Path(__file__).resolve().parent.parent / "dataset" / "cleaned"
X = pd.read_parquet(D / "X_test.parquet").iloc[::2000]
base = np.load(D / "stacking_test_features_targeted_smote.npy", mmap_mode="r")[::2000]
np.savez_compressed(Path(__file__).parent / "reference.npz",
                    X=X.to_numpy(float), columns=np.array(X.columns, dtype=str), base=np.array(base))
print(len(X), "reference flows saved")

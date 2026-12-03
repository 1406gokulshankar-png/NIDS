# check_feedback_effect.py
# Purpose: look under the hood of the feedback retrain.
# Do BEFORE / AFTER / CONTROL give different verdicts, and did the marked rows
# really become less suspicious?
import numpy as np
import pandas as pd

from app import app
import feedback as fb
from preprocess import preprocess

with app.app_context():
    rows = fb.get_feedback_rows()
    saved, old = fb.load_models()
    X_train, X_test, train_df, test_df, _ = preprocess()

    fb_X = X_test.iloc[rows]
    extra = pd.concat([fb_X] * fb.FEEDBACK_REPEAT)
    new, control, how = fb.retrain_anomaly(old, X_train, train_df, extra)

# The same fair-test rows that feedback.py uses
rng = np.random.RandomState(fb.HELDOUT_SEED)
candidates = np.setdiff1d(np.arange(len(X_test)), rows)
held = rng.choice(candidates, size=min(fb.HELDOUT_ROWS, len(candidates)), replace=False)
X_held = X_test.iloc[held]

models = {"BEFORE": old["best"], "AFTER": new["best"], "CONTROL": control["best"]}
verdict = {name: m.predict(X_held) for name, m in models.items()}

print("Fair-test rows where the verdict differs:")
print("  BEFORE vs AFTER  :", int((verdict["BEFORE"] != verdict["AFTER"]).sum()))
print("  BEFORE vs CONTROL:", int((verdict["BEFORE"] != verdict["CONTROL"]).sum()))
print("  AFTER  vs CONTROL:", int((verdict["AFTER"] != verdict["CONTROL"]).sum()))

print("\nYour", len(rows), "marked rows (margin below 0 = flagged; higher = looks more normal):")
for name, m in models.items():
    margin = m.decision_function(fb_X)
    print(f"  {name:<8} flagged: {int((margin < 0).sum()):>2} of {len(rows)}"
          f"   average margin: {margin.mean():+.4f}")
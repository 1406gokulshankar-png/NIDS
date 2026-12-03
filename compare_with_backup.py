# compare_with_backup.py
# Purpose: compare the ORIGINAL models (from models/backup) with the CURRENT models
# on rows neither of them trained on. Works even if the alerts database was reset.
import glob
import os

import joblib
import numpy as np

import feedback as fb
from preprocess import preprocess

REPLAY_ROWS = 3000   # the replay whose false alarms were used as feedback
REPLAY_SEED = 1      # replay.py uses seed 1 by default

backups = sorted(glob.glob(os.path.join(fb.MODELS_DIR, "backup", "*")))
if not backups:
    print("No models/backup folder found, so there is no saved original to compare with.")
    raise SystemExit

folder = backups[0]            # the OLDEST backup = the models from before any feedback
print("Original models taken from:", folder)
orig_best = joblib.load(os.path.join(folder, "best_model.joblib"))["model"]
orig_iso = joblib.load(os.path.join(folder, "isolation_forest.joblib"))
cur_best = joblib.load(fb.BEST_PATH)["model"]
cur_iso = joblib.load(fb.ISO_PATH)

X_train, X_test, train_df, test_df, _ = preprocess()
truth = test_df["category"].to_numpy()

# --- Rebuild the feedback rows: normal rows the ORIGINAL model falsely flagged in that replay ---
rng = np.random.RandomState(REPLAY_SEED)
replayed = rng.choice(len(X_test), size=min(REPLAY_ROWS, len(X_test)), replace=False)
X_replayed = X_test.iloc[replayed]
alerted = (orig_best.predict(X_replayed) == -1) | (orig_iso.predict(X_replayed) == -1)
rows = np.sort(replayed[alerted & (truth[replayed] == "Normal")])
print("Rebuilt feedback rows:", len(rows), "(expect 24)")
if len(rows) == 0:
    print("No false alarms found, so there is nothing to compare.")
    raise SystemExit

# --- The same fair-test rows that feedback.py uses (feedback rows excluded) ---
rng = np.random.RandomState(fb.HELDOUT_SEED)
candidates = np.setdiff1d(np.arange(len(X_test)), rows)
held = rng.choice(candidates, size=min(fb.HELDOUT_ROWS, len(candidates)), replace=False)
X_held, truth_held = X_test.iloc[held], truth[held]
is_attack = truth_held != "Normal"
X_marked = X_test.iloc[rows]


def report(name, best, iso):
    flagged = (best.predict(X_held) == -1) | (iso.predict(X_held) == -1)
    margin = best.decision_function(X_marked)
    print(f"{name:<9} false alarms: {int((flagged & ~is_attack).sum()):>3}"
          f"   attacks caught: {int((flagged & is_attack).sum()):>4}"
          f"   marked rows flagged: {int((margin < 0).sum())} of {len(rows)}"
          f"   average margin: {margin.mean():+.4f}")


report("ORIGINAL", orig_best, orig_iso)
report("CURRENT", cur_best, cur_iso)
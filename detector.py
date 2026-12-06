# detector.py
# Purpose: the two-layer "is this row suspicious?" logic, in ONE shared place,
# so every traffic source makes decisions in the same way.

import os

import joblib
import numpy as np

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")

# Layer 2 (Isolation Forest) only raises an alert when its score is at least this high.
# Scores run from 0.5 (just past the model's alarm line) to 1.0 (very strange), so 1.1 means
# Layer 2 is OFF. On the real CIC-IDS2017 test set, Layer 2 added only 11 detections out of
# 220,000 attacks but about 10,000 false alarms (raising the bar to 0.95 hardly helped),
# so it is off by default. Use 0.5 to switch it on. train_cic.py --eval-only prints a table.
LAYER2_MIN_SCORE = 1.1


def model_paths(prefix="", folder=MODELS_DIR):
    """The three model files. prefix is "" for NSL-KDD and "cic_" for CIC-IDS2017."""
    names = ("best_model", "isolation_forest", "category_model")
    return [os.path.join(folder, f"{prefix}{name}.joblib") for name in names]


def make_scaler(model, X_reference):
    """Build a function that rescales a model's raw anomaly value to 0.5 - 1.0.
    0.5 = right at the model's alarm threshold.
    1.0 = as strange as the top 20% of the rows the model flags."""
    ref = X_reference.sample(n=min(5000, len(X_reference)), random_state=0)
    raw_ref = -model.score_samples(ref)                # higher = stranger
    threshold = -model.offset_                         # the model's alarm line

    # Look only at rows the model would flag, and use their spread as the scale
    flagged_ref = raw_ref[raw_ref > threshold]
    if len(flagged_ref) > 0:
        top = max(np.percentile(flagged_ref, 80), threshold + 1e-6)
    else:
        top = threshold + 1e-6

    def scale(raw):
        s = (raw - threshold) / (top - threshold)      # 0 at threshold, 1 at "top"
        value = 0.5 + 0.5 * np.clip(s, 0.0, 1.0)       # works for one number or many
        return float(value) if np.ndim(value) == 0 else value
    return scale


class Detector:
    """Loads the three models once, then checks rows one at a time."""

    def __init__(self, X_reference, prefix="", folder=MODELS_DIR,
                 layer2_min_score=LAYER2_MIN_SCORE):
        self.layer2_min_score = layer2_min_score
        best_path, iso_path, cat_path = model_paths(prefix, folder)
        saved = joblib.load(best_path)
        self.best_name = saved["name"]
        self.best_kind = saved["kind"]
        self.best_model = saved["model"]
        self.iso = joblib.load(iso_path)
        self.cat_model = joblib.load(cat_path)

        # Predicting one row at a time is faster without multi-threading
        for m in (self.best_model, self.iso, self.cat_model):
            if hasattr(m, "n_jobs"):
                m.n_jobs = 1

        self.iso_scale = make_scaler(self.iso, X_reference)
        self.best_scale = (make_scaler(self.best_model, X_reference)
                           if self.best_kind == "anomaly" else None)

    def check_row(self, row):
        """row = a one-row table of prepared features.
        Return (attack_type, score) if the row is suspicious, else None."""
        # --- Layer 1: the best model ---
        if self.best_kind == "supervised":
            score = float(self.best_model.predict_proba(row)[0][1])   # chance it is an attack
            flagged = score >= 0.5
        else:  # an anomaly detector won
            flagged = self.best_model.predict(row)[0] == -1
            score = self.best_scale(-self.best_model.score_samples(row)[0])

        if flagged:
            category = self.cat_model.predict(row)[0]
            if category == "Normal":          # the two models disagree
                category = "Unknown"
            return category, score

        # --- Layer 2: Isolation Forest looks for anything strange ---
        # It must be strange enough (score >= layer2_min_score) to raise an alert.
        if self.iso.predict(row)[0] == -1:
            score = self.iso_scale(-self.iso.score_samples(row)[0])
            if score >= self.layer2_min_score:
                return "Unknown", score

        return None                            # looks normal, no alert

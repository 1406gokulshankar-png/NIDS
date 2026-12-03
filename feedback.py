# feedback.py
# Purpose: learn from analyst feedback.
# Alerts marked "False Positive" are added to the training data as NORMAL traffic,
# the model is refitted, and we check on rows it NEVER trained on whether
# false alarms really went down without missing more attacks.
#
# Works for both kinds of "best model":
#   - supervised (e.g. Random Forest): retrained together with the category model
#   - anomaly detector (Isolation Forest): refitted on the data it was originally
#     trained on, plus the feedback rows
#
# Run from the terminal:   python feedback.py
#   --simulate-analyst   first mark every alert that is really normal as False Positive (testing aid)
#   --force              save the new models even if the safety check says no

import json
import os
import shutil
import threading
from datetime import datetime

import joblib
import numpy as np

from evaluation import percent

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")
BEST_PATH = os.path.join(MODELS_DIR, "best_model.joblib")
ISO_PATH = os.path.join(MODELS_DIR, "isolation_forest.joblib")
CAT_PATH = os.path.join(MODELS_DIR, "category_model.joblib")
RESULT_PATH = os.path.join(BASE_DIR, "feedback_result.json")

# ---------------- Settings you can change ----------------
MIN_FEEDBACK = 5           # need at least this many False Positive alerts
FEEDBACK_REPEAT = 50       # copy each feedback row this many times
HELDOUT_ROWS = 5000        # size of the fair test sample
HELDOUT_SEED = 42          # same seed = same sample for before / after / control
MAX_DETECTION_DROP = 1.0   # allowed drop in attack detection (percentage points)
ANOMALY_TRAINED_ON = "normal"   # "auto", "normal" (normal rows only) or "all" (every training row)# ---------------------------------------------------------


def get_feedback_rows():
    """Test-row numbers of all alerts marked False Positive (needs a Flask app context)."""
    from database import Alert          # imported here so the unit tests stay light
    alerts = Alert.query.filter_by(status="False Positive").all()
    return sorted({a.test_row_index for a in alerts if a.test_row_index is not None})


def simulate_analyst():
    """TESTING AID: mark every alert that is really a normal connection as False Positive.
    This is what a perfect analyst would do. Needs a Flask app context."""
    from database import db, Alert
    from data_loader import load_nsl_kdd, TEST_PATH
    from preprocess import add_label_columns

    test_df = add_label_columns(load_nsl_kdd(TEST_PATH))
    is_attack = test_df["is_attack"].to_numpy()
    marked = 0
    for alert in Alert.query.filter_by(status="New").all():
        if alert.test_row_index is not None and is_attack[alert.test_row_index] == 0:
            alert.status = "False Positive"
            marked += 1
    db.session.commit()
    return marked


def load_models():
    """Load the three saved models used by replay.py."""
    missing = [p for p in (BEST_PATH, ISO_PATH, CAT_PATH) if not os.path.exists(p)]
    if missing:
        raise FileNotFoundError(f"Missing model files {missing}. Run the training scripts first.")
    saved = joblib.load(BEST_PATH)          # a dictionary: name, kind, model
    models = {
        "kind": saved["kind"],
        "best": saved["model"],
        "iso": joblib.load(ISO_PATH),
        "cat": joblib.load(CAT_PATH),
    }
    return saved, models


def decide(models, X):
    """Same logic as check_row() in replay.py, but for many rows at once.
    Returns: layer1 flagged?, layer2-only flagged?, alert type (one entry per row)."""
    if models["kind"] == "supervised":
        layer1 = models["best"].predict_proba(X)[:, 1] >= 0.5
    else:
        layer1 = models["best"].predict(X) == -1

    category = np.asarray(models["cat"].predict(X), dtype=object)
    iso_flag = models["iso"].predict(X) == -1
    layer2 = iso_flag & ~layer1

    alert_type = np.where(layer1, category, "Unknown").astype(object)
    alert_type[alert_type == "Normal"] = "Unknown"   # the two models disagree
    return layer1, layer2, alert_type


def alert_count(models, X):
    """How many of these rows would raise an alert?"""
    layer1, layer2, _ = decide(models, X)
    return int((layer1 | layer2).sum())


def measure(models, X, truth_cat):
    """Count false alarms, caught attacks and correct alert types on a set of rows."""
    truth_cat = np.asarray(truth_cat, dtype=object)
    layer1, layer2, alert_type = decide(models, X)
    alerted = layer1 | layer2
    is_attack = truth_cat != "Normal"
    normal = ~is_attack
    caught = alerted & is_attack
    correct_type = caught & (alert_type == truth_cat)

    return {
        "rows": int(len(truth_cat)),
        "normal_rows": int(normal.sum()),
        "attack_rows": int(is_attack.sum()),
        "false_alarms": int((alerted & normal).sum()),
        "false_alarms_layer1": int((layer1 & normal).sum()),
        "false_alarms_layer2": int((layer2 & normal).sum()),
        "attacks_caught": int(caught.sum()),
        "detection_rate": percent(int(caught.sum()), int(is_attack.sum())),
        "category_correct": int(correct_type.sum()),
        "category_accuracy": percent(int(correct_type.sum()), int(caught.sum())),
    }


def should_promote(before, after):
    """Decide if the retrained models may replace the old ones. Returns (yes/no, reason)."""
    if after["false_alarms"] >= before["false_alarms"]:
        return False, ("No reduction in false alarms on the fair test rows, "
                       "so the current models were kept.")

    b, a = before["detection_rate"], after["detection_rate"]
    if b is not None and a is not None and a < b - MAX_DETECTION_DROP:
        return False, (f"Attack detection fell by more than {MAX_DETECTION_DROP} points, "
                       "so the current models were kept.")

    return True, ("False alarms went down without losing attack detection, so the new models "
                  "were saved (old ones backed up). Restart app.py so Explain uses them.")


# ---------------- Retraining the two kinds of model ----------------
def trained_rows_count(model):
    """Estimate how many rows an Isolation Forest was trained on.
    Every tree remembers which training rows it sampled, so the biggest row number
    seen, plus 1, is (almost exactly) the size of the training set."""
    biggest = max(int(indices.max()) for indices in model.estimators_samples_)
    return biggest + 1


def pick_training_rows(model, X_train, train_df):
    """Find out which training rows the Isolation Forest was originally fitted on."""
    normal_mask = train_df["is_attack"].to_numpy() == 0
    n_normal, n_all = int(normal_mask.sum()), len(X_train)

    mode = ANOMALY_TRAINED_ON
    if mode not in ("auto", "normal", "all"):
        raise ValueError("ANOMALY_TRAINED_ON must be 'auto', 'normal' or 'all'.")

    if mode == "auto":
        try:
            n_seen = trained_rows_count(model)
        except Exception:
            n_seen = None
        if n_seen is not None and abs(n_seen - n_normal) <= 1000:
            mode = "normal"
        elif n_seen is not None and abs(n_seen - n_all) <= 1000:
            mode = "all"
        else:
            raise ValueError(
                f"Could not tell what data the Isolation Forest was trained on (it seems to have "
                f"seen about {n_seen} rows; normal-only would be {n_normal}, all rows {n_all}). "
                "Set ANOMALY_TRAINED_ON at the top of feedback.py to 'normal' or 'all'.")

    if mode == "normal":
        return X_train[normal_mask], f"{n_normal} normal training rows"
    return X_train, f"all {n_all} training rows"


def retrain_supervised(old, X_train, train_df, extra):
    """Supervised best model: retrain it and the category model on training rows + feedback."""
    import pandas as pd
    from sklearn.base import clone

    X_new = pd.concat([X_train, extra])
    y_bin = np.concatenate([train_df["is_attack"].to_numpy(), np.zeros(len(extra), dtype=int)])
    y_cat = np.concatenate([train_df["category"].to_numpy(dtype=object),
                            np.array(["Normal"] * len(extra), dtype=object)])
    new = dict(old,
               best=clone(old["best"]).fit(X_new, y_bin),
               cat=clone(old["cat"]).fit(X_new, y_cat))
    return new, None, "Supervised models retrained on all training rows + feedback rows"


def retrain_anomaly(old, X_train, train_df, extra):
    """Anomaly-detector best model: refit the Isolation Forest(s) on the ORIGINAL
    training data + feedback rows. The category model is left alone."""
    import pandas as pd
    from sklearn.base import clone

    X_base, description = pick_training_rows(old["best"], X_train, train_df)
    X_new = pd.concat([X_base, extra])
    new = dict(old,
               best=clone(old["best"]).fit(X_new),
               iso=clone(old["iso"]).fit(X_new))

    # CONTROL: the same refit WITHOUT feedback. Isolation Forests are random, so even
    # a plain refit changes results a little. The control shows how big that change is.
    control = dict(old,
                   best=clone(old["best"]).fit(X_base),
                   iso=clone(old["iso"]).fit(X_base))
    return new, control, f"Isolation Forest refitted on {description} + feedback rows"


def run_retrain(force=False):
    """Retrain from feedback. Must be called inside a Flask app context. Returns a dictionary."""
    import pandas as pd
    from preprocess import preprocess

    rows = get_feedback_rows()
    if len(rows) < MIN_FEEDBACK:
        return {"ok": False, "message":
                f"Mark at least {MIN_FEEDBACK} alerts as False Positive first (found {len(rows)})."}

    saved, old = load_models()
    X_train, X_test, train_df, test_df, _ = preprocess()
    truth = test_df["category"].to_numpy()

    fb_X = X_test.iloc[rows]
    extra = pd.concat([fb_X] * FEEDBACK_REPEAT)

    if old["kind"] == "supervised":
        new, control, how = retrain_supervised(old, X_train, train_df, extra)
    else:
        new, control, how = retrain_anomaly(old, X_train, train_df, extra)
    how += f" ({len(rows)} feedback rows, each copied {FEEDBACK_REPEAT} times)"

    # --- Fair test: rows the models never trained on (feedback rows are excluded) ---
    rng = np.random.RandomState(HELDOUT_SEED)
    candidates = np.setdiff1d(np.arange(len(X_test)), rows)
    held = rng.choice(candidates, size=min(HELDOUT_ROWS, len(candidates)), replace=False)
    X_held, truth_held = X_test.iloc[held], truth[held]

    before = measure(old, X_held, truth_held)
    after = measure(new, X_held, truth_held)
    control_result = measure(control, X_held, truth_held) if control else None

    # --- Decide ---
    promote, reason = should_promote(before, after)
    if promote and control_result:
        gain = before["false_alarms"] - after["false_alarms"]
        control_gain = before["false_alarms"] - control_result["false_alarms"]
        if control_gain >= gain:
            reason += (f" Caution: a refit WITHOUT any feedback also reduced false alarms by "
                       f"{control_gain}, so this improvement may be random refit noise rather than learning.")
    if force and not promote:
        promote, reason = True, reason + " (Saved anyway because of --force.)"

    # --- Back up, then save only the models that changed ---
    backup_folder = None
    if promote:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_folder = os.path.join(MODELS_DIR, "backup", stamp)
        os.makedirs(backup_folder, exist_ok=True)
        if new["best"] is not old["best"]:
            shutil.copy2(BEST_PATH, backup_folder)       # back up BEFORE overwriting
            new_saved = dict(saved)
            new_saved["model"] = new["best"]
            joblib.dump(new_saved, BEST_PATH)
        if new["iso"] is not old["iso"]:
            shutil.copy2(ISO_PATH, backup_folder)
            joblib.dump(new["iso"], ISO_PATH)
        if new["cat"] is not old["cat"]:
            shutil.copy2(CAT_PATH, backup_folder)
            joblib.dump(new["cat"], CAT_PATH)

    result = {
        "ok": True,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "model_kind": old["kind"],
        "how": how,
        "feedback_rows": len(rows),
        "feedback_rows_that_are_real_attacks": int((test_df["is_attack"].to_numpy()[rows] == 1).sum()),
        "feedback_repeat": FEEDBACK_REPEAT,
        "heldout": {"before": before, "after": after, "control": control_result},
        # These rows WERE trained on, so this is not a fair test (it only shows they were learned)
        "feedback_rows_alerting": {"before": alert_count(old, fb_X), "after": alert_count(new, fb_X)},
        "promoted": promote,
        "reason": reason,
        "backup_folder": backup_folder,
    }
    with open(RESULT_PATH, "w") as f:
        json.dump(result, f, indent=2)
    return result


def load_last_result():
    """The result of the last completed retrain, or None."""
    try:
        with open(RESULT_PATH) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# ---------------- Background running (used by the dashboard button) ----------------
_state = {"state": "idle", "message": ""}
_lock = threading.Lock()


def start_retrain_in_background(app, force=False):
    """Start a retrain in a separate thread. Returns False if one is already running."""
    with _lock:
        if _state["state"] == "running":
            return False
        _state.update(state="running", message="")

    def worker():
        try:
            with app.app_context():
                result = run_retrain(force=force)
            message = result["reason"] if result["ok"] else result["message"]
            with _lock:
                _state.update(state="done", message=message)
        except Exception as error:               # show the problem instead of dying silently
            with _lock:
                _state.update(state="error", message=str(error))

    threading.Thread(target=worker, daemon=True).start()
    return True


def get_status():
    with _lock:
        status = dict(_state)
    status["result"] = load_last_result()
    return status


def print_result(r):
    print("\n" + "=" * 70)
    print("FEEDBACK RETRAINING")
    print("=" * 70)
    if not r["ok"]:
        print(r["message"])
        return
    b, a = r["heldout"]["before"], r["heldout"]["after"]
    c = r["heldout"].get("control")

    def line(label, before, after, control=None, note=""):
        text = f"{label:<34}{str(before):>10}{str(after):>10}"
        if c is not None:
            text += f"{str(control):>10}"
        print(text + note)

    print("What was done          :", r["how"])
    if r["feedback_rows_that_are_real_attacks"]:
        print(f"WARNING: {r['feedback_rows_that_are_real_attacks']} of the feedback rows are real attacks "
              "in the dataset (mis-clicks?)")
    print(f"Fair test rows         : {b['rows']} (never used for retraining)\n")

    line("", "BEFORE", "AFTER", "CONTROL")
    line("False alarms", b["false_alarms"], a["false_alarms"], c and c["false_alarms"])
    line("  from Layer 1", b["false_alarms_layer1"], a["false_alarms_layer1"], c and c["false_alarms_layer1"])
    line("  from Layer 2", b["false_alarms_layer2"], a["false_alarms_layer2"], c and c["false_alarms_layer2"])
    line("Attacks caught", b["attacks_caught"], a["attacks_caught"], c and c["attacks_caught"])
    line("Detection rate %", b["detection_rate"], a["detection_rate"], c and c["detection_rate"])
    line("Alert type correct %", b["category_accuracy"], a["category_accuracy"], c and c["category_accuracy"])
    fb = r["feedback_rows_alerting"]
    line("Your marked rows still alerting", fb["before"], fb["after"], None, "   (not a fair test)")
    if c is not None:
        print("\nCONTROL = the same refit WITHOUT feedback. If AFTER is not clearly better than")
        print("CONTROL, the change may just be the random effect of refitting.")
    print("\nNew models saved:", "YES" if r["promoted"] else "NO")
    print(r["reason"])
    if r["backup_folder"]:
        print("Old models backed up to:", r["backup_folder"])


# Run with:  python feedback.py
if __name__ == "__main__":
    import sys
    from app import app

    with app.app_context():
        if "--simulate-analyst" in sys.argv:
            print("Simulated analyst marked", simulate_analyst(), "false alarms as False Positive.")
        print("Retraining... this can take a few minutes.")
        print_result(run_retrain(force="--force" in sys.argv))
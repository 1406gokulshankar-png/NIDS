# train_cic.py
# Purpose: train the three CIC-IDS2017 models and save them as models/cic_*.joblib
#     cic_preprocessor.joblib      feature order, fill values, scaler
#     cic_best_model.joblib        Layer 1 (attack or not)
#     cic_isolation_forest.joblib  Layer 2 (anything strange?)
#     cic_category_model.joblib    which category?
#     cic_replay_sample.joblib     a sample of test rows for  replay.py --source cicids
#
# Run:  python train_cic.py            (data in data/cicids2017/)
#
# Class imbalance: most flows are BENIGN and a few attacks have only a handful of rows.
# We use BOTH of these:
#   1. sampling: each label is capped (MAX_BENIGN / MAX_PER_ATTACK) in the training set
#   2. class_weight="balanced_subsample" in the Random Forests, so rare classes count more
# The test set is NOT resampled, so its numbers reflect the real mix.

import argparse
import os
import sys
import time
import traceback

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.svm import OneClassSVM

from attack_mapping import CATEGORIES
from detector import LAYER2_MIN_SCORE, make_scaler
from data_loader_cic import DEFAULT_FOLDER, load_cic, time_split
from preprocess import fit_cic_preprocessor, transform_cic, save_cic_preprocessor

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# ---------------- Settings you can change ----------------
MAX_BENIGN = 300_000
MAX_PER_ATTACK = 50_000
ISO_CONTAMINATION = 0.01     # share of normal training flows Layer 2 treats as strange
VALIDATION_FRACTION = 0.2    # latest part of each training label, used to pick Layer 1
REPLAY_SAMPLE_ROWS = 20_000
SEED = 42
# ---------------------------------------------------------


def cap_rows(train):
    """Down-sample the very large labels. Row (time) order is kept."""
    keep = []
    for label, group in train.groupby("attack_name", sort=False):
        limit = MAX_BENIGN if group["category"].iloc[0] == "Normal" else MAX_PER_ATTACK
        if len(group) > limit:
            group = group.sample(n=limit, random_state=SEED)
        keep.append(group.index.to_numpy())
    return train.loc[np.sort(np.concatenate(keep))].reset_index(drop=True)


def split_validation(train):
    """Latest VALIDATION_FRACTION of each label -> validation. Returns two True/False arrays."""
    position = train.groupby("attack_name").cumcount()
    size = train.groupby("attack_name")["attack_name"].transform("size")
    fit = (position < np.ceil(size * (1 - VALIDATION_FRACTION))).to_numpy()
    return fit, ~fit


def new_forest():
    return RandomForestClassifier(n_estimators=100, class_weight="balanced_subsample",
                                  min_samples_leaf=2, random_state=SEED, n_jobs=-1)


def fit_layer1(name, X, y):
    """Train one Layer 1 candidate. Returns (kind, model)."""
    if name == "Random Forest":
        return "supervised", new_forest().fit(X, y)
    normal = X[y.to_numpy() == 0]
    if name == "Isolation Forest":
        model = IsolationForest(n_estimators=100, contamination=ISO_CONTAMINATION,
                                random_state=SEED, n_jobs=-1)
        return "anomaly", model.fit(normal)
    small = normal.sample(n=min(10000, len(normal)), random_state=SEED)   # SVM is slow
    return "anomaly", OneClassSVM(kernel="rbf", nu=ISO_CONTAMINATION, gamma="scale").fit(small)


def attack_flags(kind, model, X):
    """1 = flagged as attack, 0 = looks normal."""
    if kind == "supervised":
        return (model.predict_proba(X)[:, 1] >= 0.5).astype(int)
    return (model.predict(X) == -1).astype(int)


def print_report(title, truth, predicted, labels):
    """Per-class precision / recall and the confusion matrix.
    If something goes wrong, the full error is printed and the run carries on."""
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)
    try:
        truth, predicted = [str(x) for x in truth], [str(x) for x in predicted]
        present = [c for c in labels if c in set(truth) | set(predicted)]
        print(classification_report(truth, predicted, labels=present, digits=3, zero_division=0))
        matrix = pd.DataFrame(confusion_matrix(truth, predicted, labels=present),
                              index=[f"true {c}" for c in present],
                              columns=[f"pred {c}" for c in present])
        print("Confusion matrix:")
        print(matrix.to_string())
    except Exception:
        print("THIS REPORT FAILED. Please send this error text:")
        traceback.print_exc(file=sys.stdout)


def detection_table(test, flags):
    """% of each ORIGINAL label that was flagged."""
    table = pd.DataFrame({"label": test["attack_name"], "category": test["category"],
                          "held_out": test["is_novel"], "flagged": flags})
    out = table.groupby("label").agg(category=("category", "first"), held_out=("held_out", "first"),
                                     rows=("flagged", "size"), flagged_pct=("flagged", "mean"))
    out["flagged_pct"] = (out["flagged_pct"] * 100).round(1)
    return out.sort_values(["held_out", "category"])


def main():
    # On Windows, output sent to a file or the console may not handle the odd character
    # in the "Web Attack" labels. Print it as "?" instead of crashing.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=DEFAULT_FOLDER, help="folder with the CSV files")
    parser.add_argument("--models", default=os.path.join(BASE_DIR, "models"),
                        help="folder to save the models in")
    parser.add_argument("--eval-only", action="store_true",
                        help="do not train: load the saved cic_*.joblib files and only print "
                             "the results (use this if the report step crashed)")
    args = parser.parse_args()
    os.makedirs(args.models, exist_ok=True)

    def path(name):
        return os.path.join(args.models, name)

    table, features = load_cic(args.data)
    train, test = time_split(table)
    del table

    if args.eval_only:
        print("--eval-only: loading the saved models, nothing is trained.")
        bundle = joblib.load(path("cic_preprocessor.joblib"))
        if bundle["feature_order"] != features:
            raise SystemExit("The saved preprocessor does not match these CSV files.")
        X_test = transform_cic(test[features], bundle)
        saved = joblib.load(path("cic_best_model.joblib"))
        best_name, best_kind, best_model = saved["name"], saved["kind"], saved["model"]
        iso = joblib.load(path("cic_isolation_forest.joblib"))
        cat_model = joblib.load(path("cic_category_model.joblib"))
    else:
        full_train_rows = len(train)
        train = cap_rows(train)
        print(f"\nTraining rows: {len(train)} (capped from {full_train_rows}) | Test rows: {len(test)}")
        print("Held-out (novel) test rows:", int(test["is_novel"].sum()))
        for category in CATEGORIES:
            n = int((train["category"] == category).sum())
            if n < 100:
                print(f"WARNING: only {n} training rows for {category}; its scores are not reliable.")

        # Learn the preprocessing from TRAIN only, save it, and reuse it unchanged
        bundle = fit_cic_preprocessor(train[features])
        X_train = transform_cic(train[features], bundle)
        X_test = transform_cic(test[features], bundle)
        y_train = train["is_attack"]

        # A reference sample of scaled training rows (used to turn raw anomaly values into scores)
        bundle["reference"] = X_train.sample(n=min(5000, len(X_train)), random_state=0)
        save_cic_preprocessor(bundle, path("cic_preprocessor.joblib"))

        # ---- Layer 1: pick the model on a validation slice of TRAIN, never on the test set ----
        fit, valid = split_validation(train)
        scores = {}
        for name in ("Isolation Forest", "Random Forest", "One-Class SVM"):
            print(f"Trying {name}...")
            start = time.time()
            kind, model = fit_layer1(name, X_train[fit], y_train[fit])
            scores[name] = f1_score(y_train[valid], attack_flags(kind, model, X_train[valid]),
                                    zero_division=0)
            print(f"  validation F1 {scores[name]:.4f}  ({time.time() - start:.1f} s)")
        best_name = max(scores, key=scores.get)
        print("Best Layer 1 model:", best_name)

        best_kind, best_model = fit_layer1(best_name, X_train, y_train)      # refit on all of train
        _, iso = fit_layer1("Isolation Forest", X_train, y_train)
        print("Training the category model...")
        cat_model = new_forest().fit(X_train, train["category"])

        joblib.dump({"name": best_name, "kind": best_kind, "model": best_model},
                    path("cic_best_model.joblib"), compress=3)
        joblib.dump(iso, path("cic_isolation_forest.joblib"), compress=3)
        joblib.dump(cat_model, path("cic_category_model.joblib"), compress=3)

    # ---- Results on the test set ----
    names = {0: "Normal", 1: "Attack"}
    layer1 = attack_flags(best_kind, best_model, X_test)
    layer2_all = attack_flags("anomaly", iso, X_test)
    # Same rule as detector.py: Layer 2 must be strange enough to count
    iso_score = make_scaler(iso, bundle["reference"])(-iso.score_samples(X_test))
    layer2 = (layer2_all & (iso_score >= LAYER2_MIN_SCORE)).astype(int)
    print(f"\nLayer 2 only counts when its score is >= {LAYER2_MIN_SCORE} (LAYER2_MIN_SCORE in detector.py; above 1.0 = off).")
    is_normal = (test["category"] == "Normal").to_numpy()
    print("Layer 2 strictness (false alarms on normal traffic / attacks Layer 1 missed that it catches):")
    for cut in (0.5, 0.7, 0.8, 0.9, 0.95, 1.1):
        on = layer2_all & (iso_score >= cut)
        print(f"  min score {cut:.2f}: false alarms {int((on & is_normal).sum()):>7} | "
              f"extra attacks {int((on & ~is_normal & (layer1 == 0)).sum()):>6}")
    for title, flags in ((f"LAYER 1 ({best_name}) on the test set", layer1),
                         ("LAYER 2 (Isolation Forest) on the test set", layer2),
                         ("BOTH LAYERS together (what raises an alert)", layer1 | layer2)):
        print_report(title, test["is_attack"].map(names), pd.Series(flags).map(names),
                     ["Normal", "Attack"])

    predicted = cat_model.predict(X_test)
    known = (~test["is_novel"]).to_numpy()
    print_report("CATEGORY MODEL, known labels only", test["category"][known], predicted[known],
                 CATEGORIES)
    if (~known).any():
        print_report("CATEGORY MODEL, held-out (novel) labels only", test["category"][~known],
                     predicted[~known], CATEGORIES)

    print("\n" + "=" * 70)
    print("% FLAGGED PER ORIGINAL LABEL (both layers). BENIGN = false alarm rate.")
    print("=" * 70)
    print(detection_table(test, layer1 | layer2).to_string())

    # ---- Save a sample of test rows (UNSCALED features) for the replay ----
    sample = test.sample(n=min(REPLAY_SAMPLE_ROWS, len(test)), random_state=SEED)
    sample = sample.drop(columns=["_time"]).reset_index(drop=True)
    joblib.dump(sample, path("cic_replay_sample.joblib"), compress=3)
    print("\nSaved cic_*.joblib files in", args.models)


if __name__ == "__main__":
    main()

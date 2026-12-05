# replay.py
# Purpose: simulate live network traffic.
# It takes test-set rows one by one, asks the models if each row is suspicious,
# and saves every flagged row as an Alert in the database.

import os
import sys
import time
import argparse
import joblib
import numpy as np
import pandas as pd
from collections import Counter

from preprocess import preprocess, transform_cic, load_cic_preprocessor, CIC_PREPROCESSOR_PATH
from detector import Detector, model_paths
from app import app                      # our Flask app (gives access to the database)
from database import db, Alert, ReplayLog          # NEW: ReplayLog added
from severity import compute_severity
from evaluation import evaluate, print_summary, save_evaluation, BASE_DIR, EVALUATION_PATH   # NEW
from response import fake_source_ip

CIC_SAMPLE_PATH = os.path.join(BASE_DIR, "models", "cic_replay_sample.joblib")
CIC_EVALUATION_PATH = os.path.join(BASE_DIR, "evaluation_cic.json")

# ---- Settings you can change from the command line ----
parser = argparse.ArgumentParser()
parser.add_argument("--source", choices=["nslkdd", "cicids", "live", "pcap"], default="nslkdd",
                    help="where the traffic comes from")
parser.add_argument("--rows", type=int, default=300, help="how many test rows to replay")
parser.add_argument("--delay", type=float, default=0.05, help="pause between rows (seconds)")
parser.add_argument("--seed", type=int, default=1, help="random seed for picking rows")
parser.add_argument("--clear", action="store_true", help="delete old alerts first")
args = parser.parse_args()

# live and pcap capture are a separate program (Phase 2)
if args.source in ("live", "pcap"):
    print(f"Real traffic is handled by a separate program. Run:\n"
          f"    python live_capture.py --source {args.source} "
          + ("--iface <name>" if args.source == "live" else "--pcap <file>"))
    sys.exit(1)

USE_CIC = args.source == "cicids"
PREFIX = "cic_" if USE_CIC else ""

# ---- Make sure the saved models from earlier phases exist ----
needed = model_paths(PREFIX)
if USE_CIC:
    needed += [CIC_PREPROCESSOR_PATH, CIC_SAMPLE_PATH]
missing = [p for p in needed if not os.path.exists(p)]
if missing:
    print("These files are missing:", missing)
    print("Run python train_cic.py first." if USE_CIC else
          "Run python train_models.py and python train_category_model.py first.")
    sys.exit(1)

# ---- Get the data ----
print("Loading test data...")
if USE_CIC:
    bundle = load_cic_preprocessor()
    test_df = joblib.load(CIC_SAMPLE_PATH)              # saved by train_cic.py
    X_test = transform_cic(test_df, bundle)             # the SAVED rules, unchanged
    X_reference = bundle["reference"]
else:
    X_reference, X_test, _, test_df, _ = preprocess()   # NSL-KDD: reference = training rows

# ---- Load the models (the two-layer logic lives in detector.py) ----
detector = Detector(X_reference, prefix=PREFIX)
print("Layer 1 model:", detector.best_name, "| Layer 2: Isolation Forest")

# Pick random rows from the test set (the same seed gives the same rows)
rng = np.random.RandomState(args.seed)
n = min(args.rows, len(X_test))
row_numbers = rng.choice(len(X_test), size=n, replace=False)


# ---- The replay loop ----
with app.app_context():
    if args.clear:
        Alert.query.delete()
        ReplayLog.query.delete()           # NEW: also clear the replay log
        db.session.commit()
        print("Old alerts deleted.")

    print(f"\nReplaying {n} rows...\n")
    alerts_made = 0
    caught = 0          # real attacks that raised an alert
    false_alarms = 0    # normal rows that raised an alert
    severity_counts = Counter()   # how many alerts of each severity
    results = []        # NEW: one entry for EVERY replayed row (used for evaluation)

    for i in row_numbers:
        row = X_test.iloc[[int(i)]]            # one row, still with column names
        info = test_df.iloc[int(i)]            # original info about that row
        result = detector.check_row(row)

        # ---- NEW (Feature 1): remember what happened to this row, alert or not ----
        flagged = result is not None
        results.append({
            "row_index": int(i),
            "attack_name": info["attack_name"],             # true name, e.g. "neptune"
            "true_category": info["category"],              # true category, e.g. "DoS"
            "is_novel": bool(info["is_novel"]),             # True = never seen in training
            "flagged": flagged,                             # did an alert fire?
            "alert_type": result[0] if flagged else None,   # e.g. "DoS" or "Unknown"
        })

        # ---- NEW (Feature 2): log EVERY row for the drift monitor ----
        # (NSL-KDD only: the drift monitor compares these row numbers with NSL-KDD)
        if not USE_CIC:
            db.session.add(ReplayLog(test_row_index=int(i), flagged=flagged))
        if len(results) % 100 == 0:        # save in batches of 100 (faster than every row)
            db.session.commit()

        if result is not None:
            attack_type, score = result
            severity = compute_severity(attack_type, score)
            alert = Alert(
                source_info=(f"CIC-IDS2017 / port {int(info['Destination Port'])}"
                             if USE_CIC and "Destination Port" in info else
                             "CIC-IDS2017 flow" if USE_CIC else
                             f"{info['protocol_type']} / {info['service']}"),
                attack_type=attack_type,
                anomaly_score=score,
                severity=severity,
                # test_row_index means "row of the NSL-KDD test file" to Explain, Report,
                # drift and feedback, so CIC rows must not use it
                test_row_index=None if USE_CIC else int(i),
                source_ip=fake_source_ip(int(i)),
            )
            if USE_CIC:                            # saved so Explain and Report work
                alert.set_features({c: (None if pd.isna(info[c]) else float(info[c]))
                                    for c in bundle["feature_order"]})
            db.session.add(alert)
            db.session.commit()
            alerts_made += 1
            severity_counts[severity] += 1
            if info["is_attack"] == 1:
                caught += 1
            else:
                false_alarms += 1
            print(f"ALERT #{alert.id:<4} {attack_type:<8} {severity:<9} "
                  f"score={score:.3f}  (truth: {info['attack_name']})")

        time.sleep(args.delay)                 # pretend traffic arrives over time

    db.session.commit()                        # NEW: save any log rows still waiting

    total_attacks = int(test_df.iloc[row_numbers]["is_attack"].sum())
    print("\n" + "=" * 50)
    print("REPLAY SUMMARY")
    print("=" * 50)
    print("Rows replayed        :", n)
    print("Alerts raised        :", alerts_made)                       # NEW: print what we counted
    print(f"Attacks caught       : {caught} of {total_attacks}")        # NEW
    print("False alarms         :", false_alarms)                      # NEW
    print("Alerts by severity   :", {lvl: severity_counts[lvl]         # NEW
                                     for lvl in ("Critical", "High", "Medium", "Low")})

    # ---- NEW (Feature 1): novel-attack evaluation ----
    metrics = evaluate(results)
    print_summary(metrics)
    path = CIC_EVALUATION_PATH if USE_CIC else EVALUATION_PATH
    save_evaluation(metrics, path)
    print("Saved", os.path.basename(path))
# explain.py
# Purpose: use SHAP to find which features pushed one alert toward "attack".

import joblib
import numpy as np
import pandas as pd
import shap

from detector import model_paths
from preprocess import preprocess, transform_cic, load_cic_preprocessor, CATEGORICAL_COLUMNS

# We load the data and model only once, then keep them here (a simple cache)
_cache = {}


def _load():
    """Load test data, the Isolation Forest and the SHAP explainer (first call only)."""
    if not _cache:
        print("Loading data for SHAP (first time only, please wait)...")
        _, X_test, _, test_df, _ = preprocess()
        iso = joblib.load("models/isolation_forest.joblib")
        _cache["X_test"] = X_test
        _cache["test_df"] = test_df
        _cache["explainer"] = shap.TreeExplainer(iso)   # fast explainer for tree models
    return _cache


def _describe(name, scaled_value, raw_row):
    """Turn a column name into something a human can read.
    One-hot columns like 'service_private' become 'service = private'."""
    for col in CATEGORICAL_COLUMNS:
        if name.startswith(col + "_"):
            category = name[len(col) + 1:]
            return f"{col} = {category}", ("yes" if scaled_value > 0.5 else "no")

    # Normal numeric column: show the ORIGINAL value (not the scaled one)
    value = float(raw_row[name])
    value = int(value) if value.is_integer() else round(value, 3)
    return name, value


def explain_row(row_index, top_n=8):
    """Explain one test-set row. Returns the top_n most influential features."""
    c = _load()
    row = c["X_test"].iloc[[row_index]]          # the row as the model sees it
    raw_row = c["test_df"].iloc[row_index]       # the same row with original values

    features = _top_features(
        c["explainer"], row, top_n,
        lambda j: _describe(row.columns[j], float(row.iloc[0, j]), raw_row))

    return {
        "model": "Isolation Forest",
        "true_label": str(raw_row["attack_name"]),
        "features": features,
    }


def _top_features(explainer, row, top_n, describe):
    """The top_n most influential features of one prepared row.
    describe(j) returns (readable name, readable value) for column number j."""
    # One SHAP number per feature
    shap_values = explainer.shap_values(row.values)[0]

    # Pick the features with the biggest influence (ignoring + or -)
    top = np.argsort(-np.abs(shap_values))[:top_n]

    features = []
    for j in top:
        name, value = describe(j)
        s = float(shap_values[j])
        features.append({
            "feature": name,
            "value": value,
            "shap": round(s, 5),
            # negative = lower "normality" score = pushes toward attack
            "direction": "toward attack" if s < 0 else "toward normal",
        })
    return features


# ---- CIC-IDS2017 / live alerts: they carry their own measurements ----
_cic_cache = {}


def explain_from_features(features_dict, top_n=8):
    """Explain a flow from its saved (unscaled) measurements {column: value}."""
    if not _cic_cache:
        bundle = load_cic_preprocessor()
        _cic_cache["bundle"] = bundle
        _cic_cache["explainer"] = shap.TreeExplainer(joblib.load(model_paths("cic_")[1]))
    bundle = _cic_cache["bundle"]
    order = bundle["feature_order"]

    # A column that was not saved is 0; a saved "None" gets the training median
    raw = pd.DataFrame([{name: features_dict.get(name, 0.0) for name in order}],
                       columns=order, dtype="float64")
    row = transform_cic(raw, bundle)

    def describe(j):
        value = raw.iloc[0, j]
        if pd.isna(value):
            return order[j], "missing"
        value = float(value)
        return order[j], int(value) if value.is_integer() else round(value, 3)

    return {
        "model": "Isolation Forest (CIC-IDS2017)",
        "true_label": None,
        "features": _top_features(_cic_cache["explainer"], row, top_n, describe),
    }
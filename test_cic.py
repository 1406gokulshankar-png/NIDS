# test_cic.py
# Tests for the CIC-IDS2017 loader and preprocessor. They use tiny made-up tables with
# placeholder column names ("feature_a"), so they need no dataset.   Run: pytest test_cic.py

import numpy as np
import pandas as pd

from attack_mapping import cic_category
from data_loader_cic import clean_file, parse_times, time_split
from preprocess import fit_cic_preprocessor, transform_cic


def test_label_mapping():
    assert cic_category("BENIGN") == "Normal"
    assert cic_category("DoS Hulk") == "DoS"
    assert cic_category("DDoS") == "DoS"
    assert cic_category("PortScan") == "Probe"
    assert cic_category("Web Attack � XSS") == "R2L"
    assert cic_category("Bot") == "R2L"
    assert cic_category("Heartbleed") == "U2R"
    assert cic_category("something new") is None


def test_cleaning_drops_identifiers_and_infinity():
    raw = pd.DataFrame({"Flow ID": ["a", "b"], "Source IP": ["x", "y"],
                        "feature_a": ["Infinity", "2"], "Label": ["BENIGN", "BENIGN"]})
    clean = clean_file(raw, "made_up.csv")
    assert "Flow ID" not in clean and "Source IP" not in clean
    assert np.isnan(clean["feature_a"].iloc[0]) and clean["feature_a"].iloc[1] == 2


def test_split_is_by_time_and_holds_out_novel():
    df = pd.DataFrame({"attack_name": ["BENIGN"] * 10 + ["DDoS"] * 4, "order": range(14)})
    train, test = time_split(df, train_fraction=0.7)
    assert list(train["order"]) == list(range(7))            # the earliest BENIGN rows
    assert "DDoS" not in set(train["attack_name"])
    assert test["is_novel"].sum() == 4


def test_saved_order_is_reused():
    train = pd.DataFrame({"feature_a": [1.0, 3.0], "feature_b": [10.0, 30.0]})
    bundle = fit_cic_preprocessor(train)
    swapped = pd.DataFrame({"feature_b": [20.0], "feature_a": [np.inf]})
    out = transform_cic(swapped, bundle)
    assert list(out.columns) == ["feature_a", "feature_b"]
    assert np.allclose(out.to_numpy(), 0.0)                  # inf -> median, which scales to 0


def test_timestamps_without_am_pm():
    times = parse_times(pd.Series(["5/7/2017 8:42", "5/7/2017 1:05"]))
    assert list(times.dt.month) == [7, 7]                    # day/month/year
    assert list(times.dt.hour) == [8, 13]                    # "1:05" means 13:05


def test_layer2_gate():
    """Layer 2 must only alert when its score reaches layer2_min_score."""
    import numpy as np, pandas as pd
    from sklearn.ensemble import IsolationForest
    from detector import make_scaler
    rng = np.random.RandomState(0)
    X = pd.DataFrame(rng.normal(size=(500, 3)), columns=list("abc"))
    iso = IsolationForest(contamination=0.05, random_state=0).fit(X)
    scale = make_scaler(iso, X)
    far = pd.DataFrame([[8.0, 8.0, 8.0]], columns=list("abc"))
    near_edge = pd.DataFrame([[2.2, 0.0, 0.0]], columns=list("abc"))
    assert scale(-iso.score_samples(far)[0]) > scale(-iso.score_samples(near_edge)[0])
    arr = scale(-iso.score_samples(pd.concat([far, near_edge])))      # works on many rows too
    assert len(arr) == 2 and arr[0] >= arr[1]

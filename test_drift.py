# test_drift.py
# Run with:  python test_drift.py

import numpy as np
import drift


def test_same_distribution_has_low_drift():
    rng = np.random.RandomState(0)
    train = rng.normal(0, 1, 5000)
    new = rng.normal(0, 1, 1000)               # same shape as train
    assert drift.psi(train, new) < 0.1
    assert drift.ks_statistic(train, new) < 0.1


def test_shifted_distribution_has_high_drift():
    rng = np.random.RandomState(0)
    train = rng.normal(0, 1, 5000)
    new = rng.normal(2, 1, 1000)               # whole curve moved to the right
    assert drift.psi(train, new) > 0.25
    assert drift.ks_statistic(train, new) > 0.5


def test_sparse_feature_drift_is_detected():
    # Mostly zeros in training (2% ones), but 30% ones in the new data
    train = np.array([0.0] * 980 + [1.0] * 20)
    new = np.array([0.0] * 700 + [1.0] * 300)
    assert drift.psi(train, new) > 0.25


def test_unchanged_constant_feature_is_zero():
    train = np.zeros(1000)
    new = np.zeros(500)
    assert drift.psi(train, new) < 0.01
    assert drift.ks_statistic(train, new) == 0.0


def test_status_boundaries():
    assert drift.status_from_share(0.0) == "Stable"
    assert drift.status_from_share(0.09) == "Stable"
    assert drift.status_from_share(0.10) == "Warning"
    assert drift.status_from_share(0.24) == "Warning"
    assert drift.status_from_share(0.25) == "Stale"


def make_columns(shifted):
    """Three fake features. If shifted=True, feature 'c' moves far away."""
    rng = np.random.RandomState(1)
    train = {"a": rng.normal(0, 1, 5000), "b": rng.normal(0, 1, 5000),
             "c": rng.normal(0, 1, 5000)}
    new = {"a": rng.normal(0, 1, 500), "b": rng.normal(0, 1, 500),
           "c": rng.normal(5 if shifted else 0, 1, 500)}
    return train, new


def test_analyze_stable():
    train, new = make_columns(shifted=False)
    result = drift.analyze(train, new)
    assert result["status"] == "Stable"
    assert result["features_drifted"] == 0


def test_analyze_finds_the_shifted_feature():
    train, new = make_columns(shifted=True)
    result = drift.analyze(train, new)
    assert result["features_drifted"] == 1
    assert result["status"] == "Stale"                  # 1 of 3 features = 33%
    assert result["top_features"][0]["feature"] == "c"  # the one we shifted


def test_too_few_rows():
    train, _ = make_columns(shifted=False)
    tiny = {"a": np.zeros(10), "b": np.zeros(10), "c": np.zeros(10)}
    assert drift.analyze(train, tiny)["status"] == "Not enough data"


if __name__ == "__main__":
    test_same_distribution_has_low_drift()
    test_shifted_distribution_has_high_drift()
    test_sparse_feature_drift_is_detected()
    test_unchanged_constant_feature_is_zero()
    test_status_boundaries()
    test_analyze_stable()
    test_analyze_finds_the_shifted_feature()
    test_too_few_rows()
    print("test_drift: all checks passed")
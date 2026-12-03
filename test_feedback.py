# test_feedback.py
# Run with:  python test_feedback.py

import numpy as np
from sklearn.ensemble import IsolationForest

from feedback import measure, should_promote, trained_rows_count


class FakeBest:
    def __init__(self, probs):
        self.probs = np.array(probs)
    def predict_proba(self, X):
        return np.column_stack([1 - self.probs, self.probs])

class FakeCat:
    def __init__(self, labels):
        self.labels = np.array(labels, dtype=object)
    def predict(self, X):
        return self.labels

class FakeIso:
    def __init__(self, flags):
        self.flags = np.array(flags)
    def predict(self, X):
        return np.where(self.flags, -1, 1)


def test_measure():
    truth = ["DoS", "DoS", "Normal", "Normal", "Normal", "Probe"]
    models = {
        "kind": "supervised",
        "best": FakeBest([0.9, 0.2, 0.8, 0.1, 0.1, 0.4]),
        "cat": FakeCat(["DoS", "Normal", "DoS", "Normal", "Normal", "Probe"]),
        "iso": FakeIso([False, False, False, True, False, True]),
    }
    m = measure(models, np.zeros((6, 2)), truth)

    assert m["normal_rows"] == 3 and m["attack_rows"] == 3
    assert m["false_alarms"] == 2             # row 2 (Layer 1) and row 3 (Layer 2)
    assert m["false_alarms_layer1"] == 1
    assert m["false_alarms_layer2"] == 1
    assert m["attacks_caught"] == 2           # rows 0 and 5
    assert m["detection_rate"] == 66.7
    assert m["category_correct"] == 1         # row 0 is "DoS"; row 5 is "Unknown", not "Probe"
    assert m["category_accuracy"] == 50.0


def stats(false_alarms, rate):
    return {"false_alarms": false_alarms, "detection_rate": rate}


def test_should_promote():
    assert should_promote(stats(10, 90.0), stats(5, 90.0))[0] is True
    assert should_promote(stats(10, 90.0), stats(10, 90.0))[0] is False    # no improvement
    assert should_promote(stats(10, 90.0), stats(12, 90.0))[0] is False    # worse
    assert should_promote(stats(10, 90.0), stats(5, 88.9))[0] is False     # lost 1.1 points
    assert should_promote(stats(10, 90.0), stats(5, 89.5))[0] is True      # lost only 0.5
    assert should_promote(stats(10, None), stats(5, None))[0] is True      # no attacks to compare


def test_trained_rows_count():
    # Train a real Isolation Forest on exactly 3000 rows. The helper should find "about 3000".
    X = np.random.RandomState(0).normal(size=(3000, 4))
    model = IsolationForest(n_estimators=100, random_state=0).fit(X)
    assert abs(trained_rows_count(model) - 3000) <= 50


if __name__ == "__main__":
    test_measure()
    test_should_promote()
    test_trained_rows_count()
    print("test_feedback: all checks passed")
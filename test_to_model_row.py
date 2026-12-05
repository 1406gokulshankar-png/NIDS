# test_to_model_row.py
# Tests for turning a cicflowmeter flow into a model row.   Run: pytest test_to_model_row.py

import numpy as np
import pandas as pd

from flow_mapping import to_model_row, missing_features
from preprocess import fit_cic_preprocessor

ORDER = ["Flow Duration", "Destination Port", "Not Produced", "Flow Bytes/s"]


def make_bundle():
    # Made-up training numbers: each column is 10 or 30, so mean 20 and spread 10
    train = pd.DataFrame({name: [10.0, 30.0] for name in ORDER})
    return fit_cic_preprocessor(train[ORDER])


def test_order_names_and_units():
    flow = {"flow_byts_s": "30", "dst_port": "10", "flow_duration": "0.00002", "extra": "x"}
    row, values = to_model_row(flow, make_bundle())
    assert list(row.columns) == ORDER and list(values) == ORDER      # the SAVED order
    assert values["Flow Duration"] == 20                            # seconds -> microseconds
    assert np.allclose(row.iloc[0][["Flow Duration", "Destination Port", "Flow Bytes/s"]],
                       [0.0, -1.0, 1.0])                            # the SAVED scaler


def test_missing_column_is_filled_with_zero():
    row, values = to_model_row({"flow_duration": 0, "dst_port": 80}, make_bundle())
    assert values["Not Produced"] == 0 and values["Flow Bytes/s"] == 0
    assert np.isclose(row.iloc[0]["Not Produced"], -2.0)            # 0, then scaled
    assert missing_features(ORDER, ["flow_duration", "dst_port"]) == ["Not Produced", "Flow Bytes/s"]


def test_infinite_value_becomes_training_median():
    flow = {"flow_duration": 0, "dst_port": 80, "flow_byts_s": "inf"}
    row, values = to_model_row(flow, make_bundle())
    assert values["Flow Bytes/s"] is None
    assert np.isclose(row.iloc[0]["Flow Bytes/s"], 0.0)

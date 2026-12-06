# flow_mapping.py
# Purpose: turn one flow from the Python "cicflowmeter" package into one row that looks
# like the CIC-IDS2017 training data.
#
# The two tools name (and sometimes measure) things differently:
#   * names:  "Flow Duration" in the dataset is "flow_duration" in cicflowmeter
#   * units:  the dataset stores times in MICROseconds, cicflowmeter in seconds

import logging

import numpy as np
import pandas as pd

from preprocess import load_cic_preprocessor, transform_cic

log = logging.getLogger("nids")

# Training column name  ->  cicflowmeter field name
CIC_TO_CFM = {
    "Destination Port": "dst_port",
    "Protocol": "protocol",            # 6 = TCP, 17 = UDP
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "tot_fwd_pkts",
    "Total Backward Packets": "tot_bwd_pkts",
    "Total Length of Fwd Packets": "totlen_fwd_pkts",
    "Total Length of Bwd Packets": "totlen_bwd_pkts",
    "Fwd Packet Length Max": "fwd_pkt_len_max",
    "Fwd Packet Length Min": "fwd_pkt_len_min",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Fwd Packet Length Std": "fwd_pkt_len_std",
    "Bwd Packet Length Max": "bwd_pkt_len_max",
    "Bwd Packet Length Min": "bwd_pkt_len_min",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Bwd Packet Length Std": "bwd_pkt_len_std",
    "Flow Bytes/s": "flow_byts_s",
    "Flow Packets/s": "flow_pkts_s",
    "Flow IAT Mean": "flow_iat_mean",
    "Flow IAT Std": "flow_iat_std",
    "Flow IAT Max": "flow_iat_max",
    "Flow IAT Min": "flow_iat_min",
    "Fwd IAT Total": "fwd_iat_tot",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Fwd IAT Std": "fwd_iat_std",
    "Fwd IAT Max": "fwd_iat_max",
    "Fwd IAT Min": "fwd_iat_min",
    "Bwd IAT Total": "bwd_iat_tot",
    "Bwd IAT Mean": "bwd_iat_mean",
    "Bwd IAT Std": "bwd_iat_std",
    "Bwd IAT Max": "bwd_iat_max",
    "Bwd IAT Min": "bwd_iat_min",
    "Fwd PSH Flags": "fwd_psh_flags",
    "Bwd PSH Flags": "bwd_psh_flags",
    "Fwd URG Flags": "fwd_urg_flags",
    "Bwd URG Flags": "bwd_urg_flags",
    "Fwd Header Length": "fwd_header_len",
    "Bwd Header Length": "bwd_header_len",
    "Fwd Packets/s": "fwd_pkts_s",
    "Bwd Packets/s": "bwd_pkts_s",
    "Min Packet Length": "pkt_len_min",
    "Max Packet Length": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Packet Length Variance": "pkt_len_var",
    "FIN Flag Count": "fin_flag_cnt",
    "SYN Flag Count": "syn_flag_cnt",
    "RST Flag Count": "rst_flag_cnt",
    "PSH Flag Count": "psh_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt",
    "URG Flag Count": "urg_flag_cnt",
    "CWE Flag Count": "cwr_flag_count",
    "ECE Flag Count": "ece_flag_cnt",
    "Down/Up Ratio": "down_up_ratio",
    "Average Packet Size": "pkt_size_avg",
    "Avg Fwd Segment Size": "fwd_seg_size_avg",
    "Avg Bwd Segment Size": "bwd_seg_size_avg",
    "Fwd Avg Bytes/Bulk": "fwd_byts_b_avg",
    "Fwd Avg Packets/Bulk": "fwd_pkts_b_avg",
    "Fwd Avg Bulk Rate": "fwd_blk_rate_avg",
    "Bwd Avg Bytes/Bulk": "bwd_byts_b_avg",
    "Bwd Avg Packets/Bulk": "bwd_pkts_b_avg",
    "Bwd Avg Bulk Rate": "bwd_blk_rate_avg",
    "Subflow Fwd Packets": "subflow_fwd_pkts",
    "Subflow Fwd Bytes": "subflow_fwd_byts",
    "Subflow Bwd Packets": "subflow_bwd_pkts",
    "Subflow Bwd Bytes": "subflow_bwd_byts",
    "Init_Win_bytes_forward": "init_fwd_win_byts",
    "Init_Win_bytes_backward": "init_bwd_win_byts",
    "act_data_pkt_fwd": "fwd_act_data_pkts",
    "min_seg_size_forward": "fwd_seg_size_min",
    "Active Mean": "active_mean",
    "Active Std": "active_std",
    "Active Max": "active_max",
    "Active Min": "active_min",
    "Idle Mean": "idle_mean",
    "Idle Std": "idle_std",
    "Idle Max": "idle_max",
    "Idle Min": "idle_min",
}

# cicflowmeter fields that are times in seconds (the dataset uses microseconds)
TIME_FIELDS = {"flow_duration"} | {
    field for field in CIC_TO_CFM.values()
    if "_iat_" in field or field.startswith(("active_", "idle_"))
}


def _simple(name):
    """"Flow_Duration" and "flow duration" both become "flowduration"."""
    return "".join(ch for ch in str(name).lower() if ch.isalnum())


_BY_SIMPLE_NAME = {_simple(name): field for name, field in CIC_TO_CFM.items()}


def find_field(column, available):
    """Which cicflowmeter field gives this training column? None if there is none."""
    field = _BY_SIMPLE_NAME.get(_simple(column))
    if field is None:                 # same name apart from spaces and capitals?
        field = next((f for f in available if _simple(f) == _simple(column)), None)
    return field if field in available else None


def missing_features(feature_order, available):
    """Training columns that cicflowmeter does not produce."""
    return [column for column in feature_order if find_field(column, available) is None]


def report_missing(feature_order, available):
    """Log a warning listing the training features we will have to fill with 0."""
    missing = missing_features(feature_order, available)
    if missing:
        log.warning("cicflowmeter does NOT produce %d of the %d training features "
                    "(they are filled with 0): %s", len(missing), len(feature_order), missing)
    else:
        log.info("cicflowmeter produces all %d training features.", len(feature_order))
    return missing


def align_features(flow, feature_order):
    """One flow (a dictionary from cicflowmeter) -> {training column: unscaled value}
    in the saved order. Missing columns become 0. Unreadable or infinite values become
    None, which the preprocessor fills with the training median."""
    values = {}
    for column in feature_order:
        field = find_field(column, flow)
        if field is None:
            values[column] = 0.0
            continue
        try:
            number = float(flow[field])
        except (TypeError, ValueError):
            number = float("nan")
        if field in TIME_FIELDS:
            number *= 1_000_000                       # seconds -> microseconds
        values[column] = number if np.isfinite(number) else None
    return values


def to_model_row(flow, bundle=None):
    """One flow -> (row ready for the models, unscaled values to store with an alert)."""
    bundle = bundle or load_cic_preprocessor()
    values = align_features(flow, bundle["feature_order"])
    table = pd.DataFrame([values], columns=bundle["feature_order"], dtype="float64")
    return transform_cic(table, bundle), values         # applies the SAVED scaler

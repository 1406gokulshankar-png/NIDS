# test_eval_pcap.py
# Tests for the lab evaluation logic (no capture needed).   Run: pytest test_eval_pcap.py

from datetime import datetime, timedelta

import pytest

from eval_pcap import load_windows, summarize, to_category

T = datetime(2026, 1, 1, 12, 0, 0)
ATTACKER = "192.0.2.20"


def window(start, end, category, attacker=""):
    return {"start": T + timedelta(seconds=start), "end": T + timedelta(seconds=end),
            "label": category, "category": category, "attacker": attacker}


def flow(at, kind=None, src=ATTACKER, length=1):
    return {"start": T + timedelta(seconds=at), "end": T + timedelta(seconds=at + length),
            "src": src, "dst": "192.0.2.10", "type": kind}


def test_labels():
    assert to_category("benign") == "Normal" and to_category("Hydra") == "R2L"
    assert to_category("probe") == "Probe" and to_category("DoS Hulk") == "DoS"
    with pytest.raises(ValueError):
        to_category("coffee")


def test_detection_and_false_alarms():
    windows = [window(0, 100, "Normal"), window(200, 300, "Probe"), window(400, 500, "DoS")]
    flows = [flow(10), flow(20, "DoS"), flow(210, "Probe"), flow(211, "Probe"), flow(410),
             flow(900, "DoS")]
    rows, totals = summarize(flows, windows)
    assert (totals["detected"], totals["attack_windows"], totals["right_type"]) == (1, 2, 1)
    assert (totals["false_flows"], totals["benign_flows"], totals["false_alerts"]) == (1, 2, 1)
    assert (totals["outside_flows"], totals["outside_flagged"]) == (1, 1)
    assert rows[1]["flagged"] == 2 and rows[1]["alerts"] == 1 and rows[1]["delay"] == 10


def test_background_alert_is_not_a_detection():
    windows = [window(0, 100, "Probe", ATTACKER)]
    rows, totals = summarize([flow(5), flow(6, "Probe", src="192.0.2.99")], windows)
    assert totals["detected"] == 0 and rows[0]["flows"] == 1


def test_empty_window_is_reported_not_counted():
    rows, totals = summarize([], [window(0, 100, "DoS")])
    assert totals["empty_windows"] == 1 and totals["attack_windows"] == 0


def test_long_flow_counts_where_it_overlaps():
    _, totals = summarize([flow(0, "DoS", length=150)], [window(100, 200, "DoS")])
    assert totals["detected"] == 1


def test_label_file_with_time_zone(tmp_path):
    path = tmp_path / "labels.csv"
    path.write_text("# comment\nstart,end,label\n"
                    "2026-01-01T17:30:00+05:30,2026-01-01T17:31:00+05:30,nmap\n")
    assert load_windows(path)[0]["start"] == T

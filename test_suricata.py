# test_suricata.py
# Tests for Phase 4: reading eve.json lines and comparing Suricata with the ML alerts.
# Uses made-up sample lines and a temporary in-memory database. Run: pytest test_suricata.py

import json
from datetime import datetime, timedelta

import pytest
from flask import Flask

from database import db, Alert, SuricataAlert
from correlation import comparison, label_alerts
from suricata_ingest import parse_line, parse_time, save_alerts

START = datetime(2026, 1, 1, 12, 0, 0)


def eve_line(timestamp="2026-01-01T17:30:00.000000+0530", event_type="alert",
             src="192.0.2.1", dst="192.0.2.9", signature="ET SCAN test", sid=1):
    return json.dumps({"timestamp": timestamp, "event_type": event_type, "src_ip": src,
                       "dest_ip": dst, "alert": {"signature": signature, "signature_id": sid,
                                                 "severity": 2}})


@pytest.fixture
def context():
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
    db.init_app(app)
    with app.app_context():
        db.create_all()
        yield


def test_time_is_converted_to_utc():
    assert parse_time("2026-01-01T17:30:00.000000+0530") == datetime(2026, 1, 1, 12, 0, 0)
    assert parse_time("not a time") is None


def test_only_alert_lines_are_read():
    assert parse_line(eve_line())["src_ip"] == "192.0.2.1"
    assert parse_line(eve_line(event_type="flow")) is None      # eve.json has other events too
    assert parse_line("{broken json") is None


def test_same_event_is_not_saved_twice(context):
    row = parse_line(eve_line())
    assert save_alerts([row]) == 1
    assert save_alerts([row]) == 0
    assert SuricataAlert.query.count() == 1


def add_ml(seconds, src="192.0.2.1", dst="192.0.2.9"):
    when = START + timedelta(seconds=seconds)
    alert = Alert(timestamp=when, last_seen=when, src_ip=src, dst_ip=dst, attack_type="Probe",
                  anomaly_score=0.9)
    db.session.add(alert)
    db.session.commit()


def add_suricata(seconds, src="192.0.2.1", dst="192.0.2.9", key="a"):
    db.session.add(SuricataAlert(timestamp=START + timedelta(seconds=seconds), src_ip=src,
                                 dst_ip=dst, signature="x", severity=2, event_key=key))
    db.session.commit()


def test_three_labels(context):
    add_ml(0)                                       # Suricata also saw this one
    add_suricata(20, key="a")                       # 20 s later: within 30 s
    add_ml(1000, src="192.0.2.5")                   # only ML saw this
    add_suricata(2000, src="192.0.2.7", key="b")    # only Suricata saw this
    result = comparison()
    assert (result["both_agree"], result["ml_only"], result["suricata_only"]) == (1, 1, 1)


def test_more_than_30_seconds_apart_does_not_agree(context):
    add_ml(0)
    add_suricata(31)
    result = comparison()
    assert (result["both_agree"], result["ml_only"], result["suricata_only"]) == (0, 1, 1)


def test_different_addresses_do_not_agree(context):
    add_ml(0, dst="192.0.2.9")
    add_suricata(5, dst="192.0.2.10")
    assert comparison()["both_agree"] == 0


def test_alerts_without_addresses_are_skipped(context):
    db.session.add(Alert(timestamp=START, attack_type="DoS", anomaly_score=0.9))   # NSL-KDD style
    db.session.commit()
    assert comparison()["ml_alerts"] == 0

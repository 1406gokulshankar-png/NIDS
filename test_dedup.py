# test_dedup.py
# Tests for the 30-second alert window, on a temporary in-memory database.
# Run: pytest test_dedup.py

from datetime import datetime, timedelta

import pytest
from flask import Flask

from database import db, Alert
from dedup import record_alert

START = datetime(2026, 1, 1, 12, 0, 0)


@pytest.fixture
def context():
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"       # never touches nids.db
    db.init_app(app)
    with app.app_context():
        db.create_all()
        yield


def add(seconds, src="192.0.2.1", kind="DoS", score=0.8):
    return record_alert(src, "192.0.2.9", kind, score, START + timedelta(seconds=seconds),
                        "TCP / port 80", {"Flow Duration": 1.0})


def test_repeat_inside_window_is_merged(context):
    first, new = add(0)
    again, new_again = add(29)
    assert new and not new_again and again.id == first.id
    assert again.count == 2 and again.last_seen == START + timedelta(seconds=29)


def test_window_does_not_slide(context):
    add(0)
    add(29)
    _, new = add(30)                      # 30 s after the alert STARTED: a new window
    assert new and Alert.query.count() == 2


def test_other_source_or_type_is_separate(context):
    add(0)
    assert add(1, src="192.0.2.2")[1]
    assert add(1, kind="Probe")[1]
    assert Alert.query.count() == 3


def test_late_flow_is_merged_and_keeps_last_seen(context):
    add(10)
    alert, new = add(5)                   # finished late, started a bit earlier
    assert not new and alert.last_seen == START + timedelta(seconds=10)


def test_stronger_score_wins(context):
    add(0, score=0.6)
    alert, _ = add(1, score=0.95)
    assert alert.anomaly_score == 0.95
    alert, _ = add(2, score=0.5)
    assert alert.anomaly_score == 0.95 and alert.count == 3

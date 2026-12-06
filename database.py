# database.py
# Purpose: describe the database tables (the "Alerts" table and the "ReplayLog" table).

import json
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text

# 'db' is the object that talks to the database.
# We create it here and connect it to the Flask app in app.py.
db = SQLAlchemy()


class Alert(db.Model):
    """One row = one alert raised by the system."""
    __tablename__ = "alerts"
    source_ip = db.Column(db.String(45))   # long enough for IPv4 or IPv6
    id = db.Column(db.Integer, primary_key=True)          # auto-numbered 1, 2, 3...
    timestamp = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),       # filled automatically
        nullable=False,
    )
    source_info = db.Column(db.String(200))               # e.g. "tcp / http"
    attack_type = db.Column(db.String(50), nullable=False)  # DoS, Probe, R2L, U2R, Unknown
    anomaly_score = db.Column(db.Float, nullable=False)   # higher = more suspicious
    severity = db.Column(db.String(20), default="Low")    # Low / Medium / High / Critical
    status = db.Column(db.String(20), default="New")      # New / Acknowledged / False Positive
    test_row_index = db.Column(db.Integer)                # row number in the test set
    # --- live / pcap / CIC-IDS2017 alerts ---
    src_ip = db.Column(db.String(45))                     # real sender (live and pcap only)
    dst_ip = db.Column(db.String(45))                     # real receiver
    features = db.Column(db.Text)                         # JSON: the flow's measurements
    count = db.Column(db.Integer, default=1)              # how many flows this alert covers
    last_seen = db.Column(db.DateTime)                    # time of the newest repeat

    # --- what Block / Unblock did (shown in the dashboard's response log) ---
    block_command = db.Column(db.Text)
    block_mode = db.Column(db.String(20))
    unblock_command = db.Column(db.Text)

    def set_features(self, values):
        self.features = json.dumps(values) if values is not None else None

    def get_features(self):
        return json.loads(self.features) if self.features else None

    def to_dict(self):
        """Turn this row into a plain dictionary (easy to send as JSON)."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "source_info": self.source_info,
            "attack_type": self.attack_type,
            "anomaly_score": round(self.anomaly_score, 4),
            "severity": self.severity,
            "status": self.status,
            "test_row_index": self.test_row_index,
            "source_ip": self.source_ip,          # address used by Block
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "count": self.count or 1,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "features": self.get_features(),
            "block_command": self.block_command,
            "block_mode": self.block_mode,
            "unblock_command": self.unblock_command,
        }


# ---------------- NEW (Feature 2) ----------------
class ReplayLog(db.Model):
    """One row = one test row that the replay checked (alert or not).
    The drift monitor uses this to know which traffic we have actually seen."""
    __tablename__ = "replay_log"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    test_row_index = db.Column(db.Integer, nullable=False)   # row number in the test set
    flagged = db.Column(db.Boolean, default=False)           # did this row raise an alert?


class SuricataAlert(db.Model):
    """One row = one alert that Suricata wrote to its eve.json file (Phase 4).
    Suricata is a separate, rule-based detector. We keep its alerts only to compare
    them with ours."""
    __tablename__ = "suricata_alerts"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True)   # UTC, no time zone
    src_ip = db.Column(db.String(45))
    dst_ip = db.Column(db.String(45))
    signature = db.Column(db.String(300))        # e.g. "ET SCAN Nmap Scripting Engine"
    severity = db.Column(db.Integer)             # Suricata: 1 = high ... 3 = low
    # Same event read twice must not be saved twice (see suricata_ingest.py)
    event_key = db.Column(db.String(300), unique=True, nullable=False)

    def to_dict(self):
        return {"id": self.id, "timestamp": self.timestamp.isoformat(), "src_ip": self.src_ip,
                "dst_ip": self.dst_ip, "signature": self.signature, "severity": self.severity}


def upgrade_database():
    """db.create_all() never changes an existing table, so add any new columns here.
    (Call inside a Flask app context.) Old alerts are kept."""
    table = Alert.__table__
    existing = {c["name"] for c in inspect(db.engine).get_columns(table.name)}
    with db.engine.begin() as connection:
        for column in table.columns:
            if column.name not in existing:
                kind = column.type.compile(db.engine.dialect)
                extra = " DEFAULT 1" if column.name == "count" else ""
                connection.execute(text(
                    f'ALTER TABLE {table.name} ADD COLUMN "{column.name}" {kind}{extra}'))
    # "WAL" lets the dashboard read while the capture process writes
    with db.engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA journal_mode=WAL")

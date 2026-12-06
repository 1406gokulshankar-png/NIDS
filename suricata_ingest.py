# suricata_ingest.py
# Purpose (Phase 4, optional): copy Suricata's alerts into our database so the dashboard can
# compare them with the ML alerts. Suricata is a separate program; this file only READS the
# eve.json log it writes. If you do not use Suricata you can ignore this file.
#
# Run:
#   python suricata_ingest.py --file /path/to/eve.json            # read it once
#   python suricata_ingest.py --file /path/to/eve.json --follow   # keep reading new lines
# (eve.json is usually in Suricata's log folder; the path depends on how you installed it.)

import argparse
import json
import os
import time
from datetime import datetime, timezone

from flask import Flask

from database import db, SuricataAlert, upgrade_database

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def parse_time(text):
    """Suricata writes times like 2026-01-01T12:00:00.123456+0530.
    Return a UTC time WITHOUT a time zone (the same way our alerts are stored)."""
    when = None
    for pattern in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            when = datetime.strptime(text, pattern)
            break
        except ValueError:
            continue
    if when is None:
        return None
    return when.astimezone(timezone.utc).replace(tzinfo=None)


def parse_line(line):
    """One line of eve.json -> a dictionary for our table, or None if it is not an alert."""
    try:
        event = json.loads(line)
    except ValueError:
        return None                                   # half-written or broken line
    if event.get("event_type") != "alert":
        return None                                   # eve.json also holds flows, dns, http...
    when = parse_time(event.get("timestamp", ""))
    alert = event.get("alert") or {}
    if when is None or not event.get("src_ip"):
        return None
    signature_id = alert.get("signature_id")
    return {
        "timestamp": when,
        "src_ip": event.get("src_ip"),
        "dst_ip": event.get("dest_ip"),
        "signature": (alert.get("signature") or "")[:300],
        "severity": alert.get("severity"),
        "event_key": f"{event.get('timestamp')}|{event.get('src_ip')}|{event.get('dest_ip')}|{signature_id}",
    }


def save_alerts(rows):
    """Save new rows (needs a Flask app context). Returns how many were new."""
    saved = 0
    for row in rows:
        if SuricataAlert.query.filter_by(event_key=row["event_key"]).first():
            continue                                  # already stored
        db.session.add(SuricataAlert(**row))
        saved += 1
    db.session.commit()
    return saved


def ingest(path, follow=False, app=None):
    """Read eve.json from the start. With follow=True keep waiting for new lines."""
    if not os.path.exists(path):
        raise SystemExit(f"Cannot find {path}. Is Suricata installed and writing eve.json?")
    total = 0
    with open(path, encoding="utf-8", errors="replace") as handle, app.app_context():
        while True:
            rows = [r for r in (parse_line(line) for line in handle) if r]
            if rows:
                total += save_alerts(rows)
                print(f"Saved {total} Suricata alerts so far")
            if not follow:
                break
            time.sleep(2)                             # wait for Suricata to write more
    return total


def make_app():
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "nids.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"connect_args": {"timeout": 30}}
    db.init_app(app)
    with app.app_context():
        db.create_all()
        upgrade_database()
    return app


def main():
    parser = argparse.ArgumentParser(description="Copy Suricata alerts from eve.json into the NIDS database.")
    parser.add_argument("--file", required=True, help="path to Suricata's eve.json")
    parser.add_argument("--follow", action="store_true", help="keep reading new lines (Ctrl+C to stop)")
    args = parser.parse_args()
    try:
        ingest(args.file, args.follow, make_app())
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()

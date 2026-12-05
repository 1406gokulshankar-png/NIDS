# dedup.py
# Purpose: avoid a flood of identical alerts. One alert per (source address, attack type)
# per 30-second window; repeats only raise "count" and update "last_seen".

from datetime import timedelta

from database import db, Alert
from severity import compute_severity

WINDOW_SECONDS = 30


def record_alert(src_ip, dst_ip, attack_type, score, when, source_info, features):
    """Save a detection. "when" is a UTC time without time zone (how the database
    stores it). Returns (alert, True if it is a NEW alert). Needs a Flask app context."""
    window = timedelta(seconds=WINDOW_SECONDS)
    # An alert's window starts at its timestamp. Finished flows can arrive slightly out
    # of order, so a flow just BEFORE that start also belongs to it.
    alert = (Alert.query
             .filter(Alert.src_ip == src_ip, Alert.attack_type == attack_type,
                     Alert.timestamp > when - window, Alert.timestamp < when + window)
             .order_by(Alert.timestamp.desc())
             .first())

    if alert is not None:
        alert.count = (alert.count or 1) + 1
        alert.last_seen = max(alert.last_seen or alert.timestamp, when)
        if score > alert.anomaly_score:              # keep the strongest evidence
            alert.anomaly_score = score
            alert.severity = compute_severity(attack_type, score)
            alert.dst_ip = dst_ip
            alert.source_info = source_info
            alert.set_features(features)
        db.session.commit()
        return alert, False

    alert = Alert(timestamp=when, last_seen=when, count=1,
                  src_ip=src_ip, dst_ip=dst_ip, source_ip=src_ip,   # source_ip: used by Block
                  source_info=source_info, attack_type=attack_type, anomaly_score=score,
                  severity=compute_severity(attack_type, score))
    alert.set_features(features)
    db.session.add(alert)
    db.session.commit()
    return alert, True

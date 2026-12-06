# correlation.py
# Purpose (Phase 4): compare our ML alerts with Suricata's alerts.
# Two alerts "agree" when they have the same (src_ip, dst_ip) and happen within 30 seconds
# of each other.
#   Both agree     = an ML alert that has a matching Suricata alert
#   ML only        = an ML alert with no matching Suricata alert
#   Suricata only  = a Suricata alert with no matching ML alert
# ML alerts that have no real addresses (NSL-KDD replay) cannot be compared and are skipped.

from datetime import timedelta

from database import Alert, SuricataAlert

WINDOW_SECONDS = 30


def label_alerts(ml_alerts, suricata_alerts, window_seconds=WINDOW_SECONDS):
    """ml_alerts / suricata_alerts: lists of objects with src_ip, dst_ip, timestamp
    (ML alerts also have last_seen). Returns (ml_labels, suricata_labels), two lists of
    text in the same order as the inputs."""
    window = timedelta(seconds=window_seconds)

    # Group Suricata alerts by address pair so each ML alert only looks at a few
    by_pair = {}
    for s in suricata_alerts:
        by_pair.setdefault((s.src_ip, s.dst_ip), []).append(s)

    matched_suricata = set()
    ml_labels = []
    for a in ml_alerts:
        # One ML alert can cover several flows: from its first time to its last_seen
        start, end = a.timestamp, (a.last_seen or a.timestamp)
        hits = [s for s in by_pair.get((a.src_ip, a.dst_ip), [])
                if start - window <= s.timestamp <= end + window]
        for s in hits:
            matched_suricata.add(id(s))
        ml_labels.append("Both agree" if hits else "ML only")

    suricata_labels = ["Both agree" if id(s) in matched_suricata else "Suricata only"
                       for s in suricata_alerts]
    return ml_labels, suricata_labels


def comparison(window_seconds=WINDOW_SECONDS):
    """Counts for the dashboard (needs a Flask app context)."""
    ml = (Alert.query.filter(Alert.src_ip.isnot(None), Alert.dst_ip.isnot(None))
          .order_by(Alert.id.desc()).limit(2000).all())
    suricata = SuricataAlert.query.order_by(SuricataAlert.id.desc()).limit(2000).all()
    ml_labels, suricata_labels = label_alerts(ml, suricata, window_seconds)
    return {
        "both_agree": ml_labels.count("Both agree"),
        "ml_only": ml_labels.count("ML only"),
        "suricata_only": suricata_labels.count("Suricata only"),
        "ml_alerts": len(ml),
        "suricata_alerts": len(suricata),
        "window_seconds": window_seconds,
    }

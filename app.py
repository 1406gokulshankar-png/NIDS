# app.py
# Purpose: the Flask web app (dashboard + JSON API for alerts).

import os
from flask import Flask, jsonify, render_template, request, redirect, url_for
from sqlalchemy import func
from database import db, Alert, ReplayLog, upgrade_database
from evaluation import load_evaluation
from correlation import comparison

# Folder where this file lives (so the database always ends up in the project root)
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# The only values allowed for an alert's status ("Blocked" is NEW in Feature 5)
VALID_STATUS = ["New", "Acknowledged", "False Positive", "Blocked"]

# We always report these names, even when their count is 0
ATTACK_TYPES = ["DoS", "Probe", "R2L", "U2R", "Unknown"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]


def other_blocked_alert(alert):
    """Another alert that is still blocking the same address, or None.
    (Several alerts can share one address, and the address is blocked only once.)"""
    if not alert.source_ip:
        return None
    return Alert.query.filter(
        Alert.source_ip == alert.source_ip,
        Alert.status == "Blocked",
        Alert.id != alert.id,
    ).first()


def release_block(alert):
    """Take the block off an alert's address, unless another blocked alert still needs it.
    Returns (worked, message). On success the unblock command is recorded on the alert."""
    from response import unblock_ip
    other = other_blocked_alert(alert)
    if other:
        alert.unblock_command = f"(none: the address stays blocked because alert #{other.id} still needs it)"
        return True, f"{alert.source_ip} stays blocked because alert #{other.id} still needs it."
    result = unblock_ip(alert.source_ip)
    if not result["ok"]:
        return False, result["message"]
    alert.unblock_command = result["command"]
    return True, result["message"]


def explain_alert_data(alert):
    """SHAP explanation: from the saved measurements if the alert has them,
    otherwise from its NSL-KDD test row."""
    # Imported here so the dashboard starts fast; SHAP loads on first use
    from explain import explain_row, explain_from_features
    if alert.features:
        return explain_from_features(alert.get_features())
    return explain_row(alert.test_row_index)


def create_app():
    app = Flask(__name__)

    # Tell Flask where the SQLite file is. It is created if it doesn't exist.
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "nids.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # The capture process writes to the same file: wait (up to 30 s) instead of failing
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"connect_args": {"timeout": 30}}

    db.init_app(app)

    # Create the tables if they don't exist yet
    with app.app_context():
        db.create_all()
        upgrade_database()        # adds new columns to an older nids.db

    # ---- Home: send the visitor to the dashboard ----
    @app.route("/")
    def home():
        return redirect(url_for("dashboard"))

    # ---- The dashboard page (the HTML lives in templates/dashboard.html) ----
    @app.route("/dashboard")
    def dashboard():
        return render_template("dashboard.html")

    # ---- List alerts (newest first, max 50). Optional filter: ?status=New ----
    @app.route("/api/alerts")
    def list_alerts():
        query = Alert.query
        status = request.args.get("status")
        if status in VALID_STATUS:
            query = query.filter_by(status=status)
        alerts = query.order_by(Alert.id.desc()).limit(50).all()
        return jsonify([a.to_dict() for a in alerts])

    # ---- Counts for the cards and charts ----
    @app.route("/api/stats")
    def stats():
        def count_by(column, names):
            # Ask the database: how many alerts per value of this column?
            rows = db.session.query(column, func.count(Alert.id)).group_by(column).all()
            counts = {name: 0 for name in names}      # start every name at 0
            for value, number in rows:
                counts[value] = number
            return counts

        return jsonify({
            "total": Alert.query.count(),
            "by_type": count_by(Alert.attack_type, ATTACK_TYPES),
            "by_severity": count_by(Alert.severity, SEVERITIES),
            "by_status": count_by(Alert.status, VALID_STATUS),
        })

    # ---- Change one alert's status (used by the buttons) ----
    @app.route("/api/alerts/<int:alert_id>/status", methods=["POST"])
    def update_status(alert_id):
        data = request.get_json(silent=True) or {}
        new_status = data.get("status")

        if new_status not in VALID_STATUS:
            return jsonify({"error": f"status must be one of {VALID_STATUS}"}), 400
        if new_status == "Blocked":
            return jsonify({"error": "Use the block action: blocking needs an explicit "
                                     "confirmation and a safety check."}), 400

        alert = db.session.get(Alert, alert_id)
        if alert is None:
            return jsonify({"error": "alert not found"}), 404

        message = None
        if alert.status == "Blocked":
            # A blocked alert can only leave this state by being marked False Positive,
            # which also removes the block.
            if new_status != "False Positive":
                return jsonify({"error": "This alert is blocked. Mark it False Positive "
                                         "to unblock it first."}), 400
            worked, message = release_block(alert)
            if not worked:
                return jsonify({"error": "Could not remove the block: " + message +
                                         " The alert stays Blocked."}), 500

        alert.status = new_status
        db.session.commit()
        result = alert.to_dict()
        if message:
            result["message"] = message
        return jsonify(result)

    # ---- NEW (Feature 5): block the address behind an alert (analyst-approved) ----
    @app.route("/api/alerts/<int:alert_id>/block", methods=["POST"])
    def block_alert(alert_id):
        from response import block_ip

        alert = db.session.get(Alert, alert_id)
        if alert is None:
            return jsonify({"error": "alert not found"}), 404
        if alert.status == "Blocked":
            return jsonify({"error": "This alert is already blocked."}), 409
        if not alert.source_ip:
            return jsonify({"error": "This alert has no source address to block."}), 400

        # The analyst must approve explicitly (the dashboard sends this after its confirm box)
        data = request.get_json(silent=True) or {}
        if data.get("confirm") is not True:
            return jsonify({"error": "Analyst confirmation is required "
                                     '(send {"confirm": true}).'}), 400

        other = other_blocked_alert(alert)
        if other:      # the address is already blocked for another alert: no new command needed
            result = {"ok": True, "mode": other.block_mode, "command": other.block_command,
                      "message": f"{alert.source_ip} was already blocked for alert #{other.id}; "
                                 "no new command was needed."}
        else:
            result = block_ip(alert.source_ip)
        if not result["ok"]:
            return jsonify({"error": result["message"]}), 400

        alert.status = "Blocked"
        alert.block_command = result["command"]
        alert.block_mode = result["mode"]
        alert.unblock_command = None
        db.session.commit()
        return jsonify({"alert": alert.to_dict(), "message": result["message"]})

    # ---- NEW (Feature 5): is blocking simulated or real? (the dashboard shows this) ----
    @app.route("/api/response/mode")
    def response_mode():
        import response
        return jsonify({"enforce": response.ENFORCE,
                        "mode": "enforced" if response.ENFORCE else "simulated"})

    # ---- Explain one alert with SHAP (used by the Explain button) ----
    @app.route("/api/alerts/<int:alert_id>/explain")
    def explain_alert(alert_id):
        alert = db.session.get(Alert, alert_id)
        if alert is None:
            return jsonify({"error": "alert not found"}), 404
        if not alert.features and alert.test_row_index is None:
            return jsonify({"error": "this alert has no saved measurements to explain"}), 400

        # Imported here so the dashboard starts fast; SHAP loads on first use
        result = explain_alert_data(alert)
        result["alert"] = alert.to_dict()
        return jsonify(result)

    # ---- Feature 1: novel-attack evaluation numbers (written by replay.py) ----
    @app.route("/api/evaluation")
    def api_evaluation():
        data = load_evaluation()
        if data is None:
            return jsonify({"error": "No evaluation yet. Run replay.py first."}), 404
        return jsonify(data)

    # ---- Phase 4: how often do our ML alerts and Suricata's alerts agree? ----
    @app.route("/api/comparison")
    def api_comparison():
        return jsonify(comparison())

    # ---- Feature 2: concept drift report.
    #      Optional: /api/drift?last=500 uses only the newest 500 replayed rows ----
    @app.route("/api/drift")
    def api_drift():
        last = request.args.get("last", type=int)

        query = ReplayLog.query.order_by(ReplayLog.id.desc())
        if last:
            query = query.limit(last)
        row_indices = [log.test_row_index for log in query.all()]

        # Imported here so the app starts fast; the data loads on first use
        from drift import compute_drift
        return jsonify(compute_drift(row_indices))

    # ---- Feature 3: retrain from analyst feedback ----
    @app.route("/api/retrain", methods=["POST"])
    def api_retrain():
        from feedback import start_retrain_in_background, MIN_FEEDBACK
        # Only NSL-KDD alerts (with a test row) can be used for retraining
        count = Alert.query.filter(Alert.status == "False Positive",
                                   Alert.test_row_index.isnot(None)).count()
        if count < MIN_FEEDBACK:
            return jsonify({"error": f"Mark at least {MIN_FEEDBACK} alerts as False Positive "
                                     f"first (found {count})."}), 400
        if not start_retrain_in_background(app):
            return jsonify({"error": "A retrain is already running."}), 409
        return jsonify({"state": "running"}), 202

    @app.route("/api/retrain/status")
    def api_retrain_status():
        from feedback import get_status
        status = get_status()
        status["false_positive_alerts"] = Alert.query.filter_by(status="False Positive").count()
        return jsonify(status)

    # ---- Feature 4: plain-English incident report for one alert ----
    @app.route("/api/alerts/<int:alert_id>/report")
    def alert_report(alert_id):
        alert = db.session.get(Alert, alert_id)
        if alert is None:
            return jsonify({"error": "alert not found"}), 404
        if not alert.features and alert.test_row_index is None:
            return jsonify({"error": "this alert has no saved measurements for a report"}), 400

        # Imported here so the dashboard starts fast (SHAP loads on first use)
        from report import make_report
        try:
            explanation = explain_alert_data(alert)
        except Exception:
            explanation = {}        # the report still works without the SHAP evidence
        refresh = request.args.get("refresh") == "1"
        return jsonify(make_report(alert.to_dict(), explanation, refresh=refresh))

    return app


app = create_app()

# This block runs only when we type:  python app.py
if __name__ == "__main__":
    app.run(debug=True)
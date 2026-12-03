# check_log.py
# Purpose: confirm that the replay logged EVERY row (not only the alerts).
from app import app
from database import ReplayLog, Alert

with app.app_context():
    print("log rows:", ReplayLog.query.count(), "| alerts:", Alert.query.count())
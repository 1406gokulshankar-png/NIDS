# check_ai.py
# Purpose: find out why the AI report writer is not being used.
# Run it in the SAME terminal window where you start the app.
import os

import report

print("GEMINI_API_KEY set in this window   :", bool(os.environ.get("GEMINI_API_KEY", "").strip()))
print("ANTHROPIC_API_KEY set in this window:", bool(os.environ.get("ANTHROPIC_API_KEY", "").strip()))

provider, key = report.get_provider()
if not provider:
    raise SystemExit("\nNo key found, so the app can only write template reports.\n"
                     "Set the key in THIS window and run this script again.")

print("\nProvider that will be used:", provider, "| key length:", len(key))
sample_alert = {"id": 0, "attack_type": "DoS", "severity": "High", "anomaly_score": 0.9,
                "source_info": "tcp / http", "timestamp": "2026-01-01T00:00:00"}
context = report.build_context(sample_alert, {"features": [
    {"feature": "count", "value": 229, "direction": "toward attack"}]})

print("Sending a small test request...")
try:
    text, model = report.call_llm(provider, context, report.get_mitre("DoS"), key)
    parsed = report.parse_llm_json(text)
    print("\nSUCCESS. Model:", model)
    print("Summary:", parsed["summary"])
except Exception as error:
    print("\nFAILED:", error)
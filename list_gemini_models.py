# list_gemini_models.py
# Purpose: show which Gemini models your key can use, and which one report.py would pick.
import os

import report

key = os.environ.get("GEMINI_API_KEY", "").strip()
if not key:
    raise SystemExit("Set GEMINI_API_KEY first (see Step 4).")

try:
    names = report.gemini_model_names(key)
except RuntimeError as error:
    raise SystemExit(f"Could not list models: {error}")

print("Models that can generate text and have 'flash' in the name:")
for name in sorted(n for n in names if "flash" in n):
    print("  ", name)
print("\nreport.py would pick:", report.choose_model(names))
print('To choose another one, run:  $env:GEMINI_MODEL = "model-name"')
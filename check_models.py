   # check_models.py
   # Purpose: are Layer 1 and Layer 2 the same Isolation Forest, or different?
import joblib

saved = joblib.load("models/best_model.joblib")
iso = joblib.load("models/isolation_forest.joblib")

print("Layer 1:", saved["name"], "| kind:", saved["kind"])
print("Layer 1 settings:", saved["model"].get_params())
print("Layer 2 settings:", iso.get_params())
print("Identical settings:", saved["model"].get_params() == iso.get_params())
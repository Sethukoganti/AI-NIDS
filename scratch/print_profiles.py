import json
from pathlib import Path

backend_ml = Path("backend/app/ml")

with open(backend_ml / "class_profiles.json") as f:
    class_profiles = json.load(f)

with open(backend_ml / "feature_importance.json") as f:
    feature_importance = json.load(f)

for c in ['Bot', 'Brute Force', 'DDoS', 'DoS']:
    print(f"=== {c} ===")
    feats = class_profiles['profiles'][c]['features']
    for f in list(feats.keys())[:10]:
        v = feats[f]
        print(f"  {f:<28} | Med: {v.get('median'):<10} | Norm: {v.get('normal_median'):<10} | Ratio: {v.get('ratio_vs_normal_median')} | P95: {v.get('p95')}")

print("\n--- TOP 20 FEATURE IMPORTANCES ---")
for item in feature_importance["importances"][:20]:
    print(f"  {item['feature']:<32}: {item['importance']*100:.3f}%")


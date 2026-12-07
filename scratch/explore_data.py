import json
from pathlib import Path

backend_ml = Path("backend/app/ml")

with open(backend_ml / "class_profiles.json") as f:
    class_profiles = json.load(f)

with open(backend_ml / "feature_importance.json") as f:
    feature_importance = json.load(f)

with open(backend_ml / "evaluation.json") as f:
    evaluation = json.load(f)

with open(backend_ml / "model_metadata.json") as f:
    metadata = json.load(f)

print("Classes in profiles:", list(class_profiles["profiles"].keys()))
print("Ranked features in profiles:", class_profiles["features_ranked"][:15])

print("\n--- Summary per class ---")
for cls_name, cls_data in class_profiles["profiles"].items():
    print(f"\n=== {cls_name} (Training Rows: {cls_data.get('rows_in_training_table')}) ===")
    feats = cls_data["features"]
    # Sort by deviation from normal
    deviations = []
    for fname, fvals in feats.items():
        med = fvals.get("median")
        norm_med = fvals.get("normal_median")
        ratio = fvals.get("ratio_vs_normal_median")
        p95 = fvals.get("p95")
        mean = fvals.get("mean")
        max_val = fvals.get("max")
        deviations.append((fname, med, norm_med, ratio, mean, p95, max_val))
    
    # print top 10 features for this class
    for fname, med, norm_med, ratio, mean, p95, max_val in deviations[:10]:
        r_str = f"{ratio:.2f}x" if ratio is not None else "N/A"
        print(f"  {fname:<28} | Med: {med:<10} | NormMed: {norm_med:<10} | Ratio: {r_str:<8} | Mean: {mean:<10.2f} | P95: {p95:<10.2f}")

print("\n--- Model Performance Summary ---")
print("Accuracy:", evaluation.get("accuracy"))
print("Macro F1:", evaluation.get("macro_f1"))
for cls_name, metrics in evaluation.get("per_class", {}).items():
    print(f"  {cls_name:<16}: Precision={metrics['precision']:.4f}, Recall={metrics['recall']:.4f}, F1={metrics['f1']:.4f}, Support={metrics['support']}")


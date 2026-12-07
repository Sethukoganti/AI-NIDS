import json
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np

# Create chart directory
chart_dir = Path("scratch/charts")
chart_dir.mkdir(parents=True, exist_ok=True)

backend_ml = Path("backend/app/ml")

with open(backend_ml / "feature_importance.json") as f:
    feat_imp = json.load(f)

with open(backend_ml / "evaluation.json") as f:
    eval_data = json.load(f)

with open(backend_ml / "class_profiles.json") as f:
    class_profiles = json.load(f)

# ---------------------------------------------------------
# Chart 1: Top 15 Feature Importances
# ---------------------------------------------------------
plt.style.use('seaborn-v0_8-whitegrid' if 'seaborn-v0_8-whitegrid' in plt.style.available else 'default')
fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=300)

top_feats = feat_imp["importances"][:15]
names = [f["feature"] for f in reversed(top_feats)]
vals = [f["importance"] * 100 for f in reversed(top_feats)]

colors = ['#1e3a8a' if i >= len(names)-3 else '#2563eb' if i >= len(names)-8 else '#3b82f6' for i in range(len(names))]
bars = ax.barh(names, vals, color=colors, height=0.65, edgecolor='#1d4ed8', linewidth=0.5)

for bar in bars:
    w = bar.get_width()
    ax.text(w + 0.08, bar.get_y() + bar.get_height()/2, f'{w:.2f}%', 
            va='center', ha='left', fontsize=8.5, fontweight='bold', color='#1e293b')

ax.set_xlim(0, max(vals) * 1.15)
ax.set_xlabel('Mean Decrease in Impurity (Gini Importance %)', fontsize=10, fontweight='bold', color='#0f172a', labelpad=8)
ax.set_title('Top 15 Most Discriminating Network Flow Features in AI-NIDS Random Forest', fontsize=11, fontweight='bold', color='#0f172a', pad=12)
ax.tick_params(axis='y', labelsize=8.5, labelcolor='#1e293b')
ax.tick_params(axis='x', labelsize=8.5, labelcolor='#1e293b')
plt.tight_layout()
fig.savefig(chart_dir / "top_features.png", dpi=300)
plt.close(fig)
print("Saved top_features.png")

# ---------------------------------------------------------
# Chart 2: Normalized Confusion Matrix
# ---------------------------------------------------------
cm_labels = eval_data["confusion_matrix"]["labels"]
matrix = np.array(eval_data["confusion_matrix"]["matrix"])

# row-normalize matrix (recall per true class)
with np.errstate(divide='ignore', invalid='ignore'):
    norm_matrix = matrix.astype(float) / matrix.sum(axis=1, keepdims=True)
    norm_matrix = np.nan_to_num(norm_matrix)

fig, ax = plt.subplots(figsize=(8.5, 7.0), dpi=300)
cax = ax.matshow(norm_matrix, cmap='Blues', vmin=0, vmax=1.0)

for i in range(len(cm_labels)):
    for j in range(len(cm_labels)):
        val = norm_matrix[i, j]
        cnt = matrix[i, j]
        txt = f"{val:.1%}\n({cnt})" if cnt > 0 else "0"
        color = "white" if val > 0.55 else "#1e293b"
        weight = 'bold' if val > 0.55 else 'normal'
        ax.text(j, i, txt, ha="center", va="center", color=color, fontsize=6.8, fontweight=weight)

fig.colorbar(cax, ax=ax, fraction=0.046, pad=0.04, label="Recall (Proportion of True Class)")
ax.set_xticks(range(len(cm_labels)))
ax.set_yticks(range(len(cm_labels)))
ax.set_xticklabels(cm_labels, rotation=40, ha="left", fontsize=8, fontweight='bold', color='#1e293b')
ax.set_yticklabels(cm_labels, fontsize=8, fontweight='bold', color='#1e293b')
ax.set_xlabel('Predicted Traffic Class', fontsize=10, fontweight='bold', color='#0f172a', labelpad=10)
ax.set_ylabel('True Traffic Class (Ground Truth)', fontsize=10, fontweight='bold', color='#0f172a', labelpad=10)
ax.set_title('AI-NIDS Normalized Confusion Matrix on Held-Out Test Split (N = 65,320)', fontsize=11, fontweight='bold', color='#0f172a', pad=15)
plt.tight_layout()
fig.savefig(chart_dir / "confusion_matrix.png", dpi=300)
plt.close(fig)
print("Saved confusion_matrix.png")

# ---------------------------------------------------------
# Chart 3: Per-Class F1-Score & Support
# ---------------------------------------------------------
classes = list(eval_data["per_class"].keys())
f1_scores = [eval_data["per_class"][c]["f1"] * 100 for c in classes]
precisions = [eval_data["per_class"][c]["precision"] * 100 for c in classes]
recalls = [eval_data["per_class"][c]["recall"] * 100 for c in classes]

fig, ax = plt.subplots(figsize=(8.5, 4.2), dpi=300)
x = np.arange(len(classes))
width = 0.26

rects1 = ax.bar(x - width, precisions, width, label='Precision', color='#0284c7')
rects2 = ax.bar(x, recalls, width, label='Recall', color='#10b981')
rects3 = ax.bar(x + width, f1_scores, width, label='F1-Score', color='#6366f1')

ax.set_ylabel('Metric Score (%)', fontsize=9.5, fontweight='bold', color='#0f172a')
ax.set_title('Per-Class Evaluation Metrics (Precision, Recall, F1) on Test Split', fontsize=10.5, fontweight='bold', color='#0f172a', pad=12)
ax.set_xticks(x)
ax.set_xticklabels(classes, rotation=25, ha='right', fontsize=8, fontweight='bold', color='#1e293b')
ax.set_ylim(75, 102)
ax.legend(loc='lower left', frameon=True, facecolor='white', framealpha=0.9, fontsize=8.5)
plt.tight_layout()
fig.savefig(chart_dir / "per_class_metrics.png", dpi=300)
plt.close(fig)
print("Saved per_class_metrics.png")

# ---------------------------------------------------------
# Chart 4: Key Feature Deviation Ratios Across Threat Families
# ---------------------------------------------------------
# Let's compare Average Packet Size median ratio vs Normal Traffic for each attack class
attacks = [c for c in class_profiles["profiles"].keys() if c != "Normal Traffic"]
pkt_size_ratios = []
iat_ratios = []

for a in attacks:
    feats = class_profiles["profiles"][a]["features"]
    pkt_size_ratios.append(feats.get("Average Packet Size", {}).get("ratio_vs_normal_median", 1.0) or 0.0)
    # Flow IAT Max ratio
    iat_ratios.append(min(feats.get("Flow IAT Max", {}).get("ratio_vs_normal_median", 1.0) or 0.0, 150.0)) # cap for visualization

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.0, 4.2), dpi=300)

y_pos = np.arange(len(attacks))
colors = ['#dc2626' if r > 5 else '#f59e0b' if r > 1 else '#0284c7' for r in pkt_size_ratios]
ax1.barh(y_pos, pkt_size_ratios, color=colors, height=0.6)
ax1.axvline(1.0, color='#64748b', linestyle='--', linewidth=1, label='Normal Traffic Baseline (1.0x)')
ax1.set_yticks(y_pos)
ax1.set_yticklabels(attacks, fontsize=8, fontweight='bold', color='#1e293b')
ax1.set_xlabel('Ratio vs Normal Median (x times)', fontsize=9, fontweight='bold', color='#0f172a')
ax1.set_title('Average Packet Size Deviation vs Normal', fontsize=9.5, fontweight='bold', color='#0f172a')
ax1.legend(loc='lower right', fontsize=7.5)

colors2 = ['#dc2626' if r > 50 else '#f59e0b' if r > 5 else '#0284c7' for r in iat_ratios]
ax2.barh(y_pos, iat_ratios, color=colors2, height=0.6)
ax2.axvline(1.0, color='#64748b', linestyle='--', linewidth=1, label='Normal Baseline (1.0x)')
ax2.set_yticks(y_pos)
ax2.set_yticklabels(['']*len(attacks)) # hide labels on 2nd axis
ax2.set_xlabel('Ratio vs Normal Median (capped at 150x)', fontsize=9, fontweight='bold', color='#0f172a')
ax2.set_title('Flow IAT Max (Idle Latency) Deviation', fontsize=9.5, fontweight='bold', color='#0f172a')
ax2.legend(loc='lower right', fontsize=7.5)

plt.tight_layout()
fig.savefig(chart_dir / "feature_deviations.png", dpi=300)
plt.close(fig)
print("Saved feature_deviations.png")

